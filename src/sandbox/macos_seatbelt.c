/* SPDX-License-Identifier: Apache-2.0 */
/* macOS backend: Seatbelt, through Apple's sandbox-exec (DESIGN.md 6.1). */
#include "macos_log.h"
#include "sandbox.h"
#include "seatbelt_profile.h"
#include "src/net/proxy.h"
#include "src/supervise.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <libproc.h>
#include <limits.h>
#include <mach-o/dyld.h>
#include <mach/mach_time.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SANDBOX_EXEC "/usr/bin/sandbox-exec"
#define START_TIMEOUT_MS 15000

extern char **environ;

static char *os_version(void) {
    char v[64] = "";
    size_t n = sizeof v - 1;
    if (sysctlbyname("kern.osproductversion", v, &n, NULL, 0) != 0 || !v[0])
        return st_strdup("unknown");
    return st_strdup(v);
}

char *st_sandbox_describe(void) {
    char *v = os_version();
    char *s = st_asprintf("seatbelt (macOS %s)", v);
    free(v);
    return s;
}

char *st_sandbox_version(void) {
    return os_version();
}

bool st_sandbox_probe(st_err *err) {
    if (access(SANDBOX_EXEC, X_OK) != 0) {
        st_err_set(err, SANDBOX_EXEC " is not available on this system");
        return false;
    }
    return true; /* the canary checks prove the rest, on every run */
}

/* ---- Private directory ---- */

typedef struct {
    char *root;
    char *tmp;     /* the command's TMPDIR */
    char *markers; /* never readable from inside */
    char tag[32];
    char token[40];
} private_dirs;

static int remove_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb, (void)type, (void)ftw;
    (void)remove(path); /* carry on, to remove as much as possible */
    return 0;
}

/* The command may have locked directories that now have to be removed. */
static int unlock_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb, (void)ftw;
    if (type == FTW_D || type == FTW_DNR)
        (void)lchflags(path, 0), (void)chmod(path, 0700);
    return 0;
}

static void dirs_free(private_dirs *d) {
    if (d->root) {
        nftw(d->root, unlock_entry, 16, FTW_PHYS);
        nftw(d->root, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
    }
    free(d->root);
    free(d->tmp);
    free(d->markers);
    *d = (private_dirs){0};
}

static bool create(const char *dir, const char *name, const char *text) {
    char *path = st_asprintf("%s/%s", dir, name);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok = fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text);
    if (fd >= 0)
        close(fd);
    free(path);
    return ok;
}

static bool dirs_make(private_dirs *d, const char *git_config, st_err *err) {
    uint8_t rnd[24];
    char hex[49];
    st_random(rnd, sizeof rnd);
    st_hex(rnd, sizeof rnd, hex);
    snprintf(d->tag, sizeof d->tag, "stanch-%.16s", hex);
    snprintf(d->token, sizeof d->token, "canary-%.24s", hex + 16);
    const char *base = getenv("TMPDIR");
    char *made = st_asprintf("%s/stanch-XXXXXX", base && base[0] == '/' ? base : "/tmp");
    bool ok = mkdtemp(made) != NULL && (d->root = realpath(made, NULL)) != NULL;
    free(made);
    if (ok) {
        d->tmp = st_asprintf("%s/tmp", d->root);
        d->markers = st_asprintf("%s/markers", d->root);
        char *masked = st_asprintf(".env.%s", d->token);
        char *nested = st_asprintf("%s/%s", d->tmp, d->token);
        ok = mkdir(d->tmp, 0700) == 0 && mkdir(d->markers, 0700) == 0 && mkdir(nested, 0700) == 0 &&
             create(d->tmp, masked, "x\n") && create(d->markers, d->token, "x\n") &&
             (!git_config || create(d->tmp, "gitconfig", git_config));
        for (int i = 0; ok && i < ST_MARKERS; i++) {
            char *name = st_asprintf("%s.%d", d->token, i);
            ok = create(d->markers, name, "x\n");
            free(name);
        }
        free(nested);
        free(masked);
    }
    if (!ok)
        st_err_set(err, "cannot create a private directory: %s", strerror(errno));
    return ok;
}

/* ---- Inside the sandbox, just before the command ---- */

static void tell(int fd, const char *msg) {
    (void)!write(fd, msg, strlen(msg));
}

/* True if the attempt was refused by the sandbox. */
static bool refused_open(const char *path, int flags) {
    errno = 0;
    int fd = open(path, flags | O_CLOEXEC, 0600);
    if (fd >= 0) {
        close(fd);
        return false;
    }
    return errno == EPERM;
}

static bool refused_connect(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return errno == EPERM;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    errno = 0;
    int r = connect(fd, (struct sockaddr *)&a, sizeof a);
    bool refused = r != 0 && errno == EPERM;
    close(fd);
    return refused;
}

/* Tries what the rules forbid. The last attempts carry the token, which keeps
 * them out of the count. Returns NULL if everything was refused. */
static const char *canaries(const char *root, const char *token, bool net_denied) {
    if (net_denied && !refused_connect())
        return "a network connection was not blocked";
    char *masked = st_asprintf("%s/tmp/.env.%s", root, token);
    char *outside = st_asprintf("%s/markers/%s", root, token);
    char *create = st_asprintf("%s/markers/%s.new", root, token);
    char *git = st_asprintf("%s/tmp/%s/.git", root, token);
    const char *problem = NULL;
    if (!refused_open(masked, O_RDONLY))
        problem = "reading a protected file was not blocked";
    else if (!refused_open(outside, O_RDONLY))
        problem = "reading outside the workspace was not blocked";
    else if (!refused_open(create, O_WRONLY | O_CREAT))
        problem = "writing outside the workspace was not blocked";
    else if (mkdir(git, 0700) == 0 || errno != EPERM)
        problem = "creating a protected directory was not blocked";
    free(masked);
    free(outside);
    free(create);
    free(git);
    return problem;
}

/* argv: <status fd> <go fd> <private root> <token> <net denied: 0|1> <command...> */
static int enter(int argc, char **argv) {
    if (argc < 6)
        return ST_EXIT_REFUSED;
    int status = atoi(argv[0]), go = atoi(argv[1]);
    for (int fd = 3; fd < 1024; fd++)
        if (fd != status && fd != go)
            close(fd);
    fcntl(status, F_SETFD, FD_CLOEXEC);
    fcntl(go, F_SETFD, FD_CLOEXEC);
    const char *problem = canaries(argv[2], argv[3], strcmp(argv[4], "1") == 0);
    if (problem) {
        tell(status, problem);
        return ST_EXIT_REFUSED;
    }
    tell(status, "ready");
    char c = 0;
    ssize_t r;
    while ((r = read(go, &c, 1)) < 0 && errno == EINTR)
        ;
    if (r != 1 || c != 'g')
        return ST_EXIT_REFUSED;
    execvp(argv[5], argv + 5);
    int e = errno;
    fprintf(stderr, "stanch: cannot run %s: %s\n", argv[5], strerror(e));
    return e == ENOENT ? 127 : 126;
}

/* argv: <directory> <token> */
static int mark(int argc, char **argv) {
    if (argc != 2)
        return ST_EXIT_USAGE;
    for (int i = 0; i < ST_MARKERS; i++) {
        char *path = st_asprintf("%s/%s.%d", argv[0], argv[1], i);
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0)
            close(fd);
        free(path);
    }
    return 0;
}

/* ---- Launching ---- */

static char *self_path(void) {
    uint32_t n = 0;
    _NSGetExecutablePath(NULL, &n);
    char *raw = st_malloc(n + 1);
    char *real = _NSGetExecutablePath(raw, &n) == 0 ? realpath(raw, NULL) : NULL;
    free(raw);
    return real;
}

/* Resolves links in the longest part of the path that exists. */
static char *resolve(const char *path) {
    char *real = realpath(path, NULL);
    if (real)
        return real;
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path)
        return st_strdup(path);
    char *parent = st_strndup(path, (size_t)(slash - path));
    char *up = resolve(parent);
    real = st_asprintf("%s%s", strcmp(up, "/") == 0 ? "" : up, slash);
    free(parent);
    free(up);
    return real;
}

static void resolve_all(const st_strv *in, st_strv *out) {
    for (size_t i = 0; i < in->n; i++)
        st_strv_take(out, resolve(in->v[i]));
}

static void sandbox_argv(st_strv *argv, const st_buf *rules, const st_strv *params) {
    st_strv_add(argv, SANDBOX_EXEC);
    for (size_t i = 0; i < params->n; i++)
        st_strv_add(argv, params->v[i]);
    st_strv_add(argv, "-p");
    st_strv_add(argv, rules->p);
}

static void build_env(const st_sandbox_spec *s, const char *tmp, st_strv *env) {
    for (char **e = environ; *e; e++) {
        size_t n = strcspn(*e, "=");
        char *name = st_strndup(*e, n);
        if (st_policy_env_allowed(s->policy, name))
            st_strv_add(env, *e);
        free(name);
    }
    st_strv_take(env, st_asprintf("TMPDIR=%s", tmp));
    if (s->git_config && !st_policy_env_allowed(s->policy, "GIT_CONFIG_GLOBAL"))
        st_strv_take(env, st_asprintf("GIT_CONFIG_GLOBAL=%s/gitconfig", tmp));
}

/* Trigger refusals that must show up in the log if it is being read. */
static void trigger_markers(const private_dirs *d, const char *self) {
    st_buf rules = {0};
    st_strv params = {0}, argv = {0};
    st_profile_marker(d->tag, d->markers, &rules, &params);
    sandbox_argv(&argv, &rules, &params);
    st_strv_add(&argv, self);
    st_strv_add(&argv, "__marker");
    st_strv_add(&argv, d->markers);
    st_strv_add(&argv, d->token);
    pid_t pid = fork();
    if (pid == 0) {
        st_supervise_child();
        execv(SANDBOX_EXEC, argv.v);
        _exit(127);
    }
    while (pid > 0 && waitpid(pid, NULL, 0) < 0 && errno == EINTR)
        ;
    st_strv_free(&argv);
    st_strv_free(&params);
    st_buf_free(&rules);
}

/* ---- Cleaning up ----
 *
 * macOS has no process namespace, and a process can detach from its parent, its
 * group and its session. It cannot leave its sandbox, though. This run's sandbox
 * is the only one that may read `tmp` and may not read `markers`, so asking the
 * kernel about those two finds every process that belongs to it. The command can
 * neither remove nor rename them. */

typedef int (*check_fn)(pid_t, const char *, int, ...);

static int find_confined(const private_dirs *d, int sig) {
    static check_fn check;
    static int flags;
    if (!check) {
        *(void **)&check = dlsym(RTLD_DEFAULT, "sandbox_check");
        const int *quiet = dlsym(RTLD_DEFAULT, "SANDBOX_CHECK_NO_REPORT");
        if (!check || !quiet)
            return -1;
        flags = 1 /* SANDBOX_FILTER_PATH */ | *quiet;
    }
    int cap = proc_listallpids(NULL, 0) + 256;
    pid_t *pids = st_calloc((size_t)cap, sizeof *pids);
    int n = proc_listallpids(pids, cap * (int)sizeof *pids), found = 0;
    for (int i = 0; i < n; i++) {
        if (pids[i] <= 1 || pids[i] == getpid() ||
            check(pids[i], "file-read-data", flags, d->tmp) != 0 ||
            check(pids[i], "file-read-data", flags, d->markers) != 1)
            continue;
        found++;
        if (sig)
            kill(pids[i], sig);
    }
    free(pids);
    return found;
}

static void stop_leftovers(const private_dirs *d, pid_t group) {
    kill(-group, SIGTERM);
    int left = find_confined(d, SIGTERM);
    for (int i = 0; i < 20 && left > 0; i++) {
        usleep(50000);
        left = find_confined(d, 0);
    }
    kill(-group, SIGKILL);
    /* New processes can appear while old ones are being stopped. */
    for (int i = 0; i < 200 && left > 0; i++) {
        left = find_confined(d, SIGKILL);
        usleep(20000);
    }
    if (left != 0)
        fprintf(stderr, "stanch: warning: some of the command's processes may still be running; "
                        "they remain confined\n");
}

/* ---- Running ---- */

typedef struct {
    int status_fd;
    st_buf said;
    st_live_log *live;
} watch;

static void on_readable(void *ctx, int index) {
    watch *w = ctx;
    if (index == 1) {
        st_live_log_read(w->live);
        return;
    }
    char b[256];
    ssize_t r = read(w->status_fd, b, sizeof b);
    if (r > 0 && w->said.len < 1024) {
        st_buf_add(&w->said, b, (size_t)r);
    } else if (r == 0 || errno != EINTR) {
        close(w->status_fd);
        w->status_fd = -1;
    }
}

static bool step(st_supervisor *sup, watch *w, int timeout_ms) {
    const int fds[] = {w->status_fd, st_live_log_fd(w->live)};
    return st_supervise_step(sup, fds, 2, on_readable, w, timeout_ms);
}

bool st_sandbox_run(const st_sandbox_spec *spec, st_sandbox_result *out, st_err *err) {
    *out = (st_sandbox_result){.refusal_count = -1, .refusal_count_min = -1};
    private_dirs d = {0};
    st_strv read = {0}, write_ = {0}, streams = {0}, params = {0}, argv = {0}, env = {0};
    st_buf rules = {0};
    watch w = {.status_fd = -1};
    int st[2] = {-1, -1}, go[2] = {-1, -1};
    bool started = false, ended = false;
    st_supervisor *sup = NULL;
    pid_t pid = -1;
    const bool proxied = spec->policy->net == ST_NET_ALLOWLIST;
    st_proxy proxy = {.pid = -1, .report = -1};
    int proxy_port = 0, listener = -1;
    char *key_dir = resolve(spec->key_dir), *self = self_path();
    const time_t began = time(NULL);

    if (!self) {
        st_err_set(err, "cannot find the stanch executable");
        goto out;
    }
    if (!dirs_make(&d, spec->git_config, err))
        goto out;
    if (proxied && (listener = st_proxy_listen(&proxy_port)) < 0) {
        st_err_set(err, "cannot open a port for the proxy: %s", strerror(errno));
        goto out;
    }
    resolve_all(&spec->policy->read, &read);
    resolve_all(&spec->policy->write, &write_);
    for (int fd = 0; fd < 3; fd++) {
        char path[PATH_MAX];
        struct stat sb;
        if (fstat(fd, &sb) == 0 && S_ISREG(sb.st_mode) && fcntl(fd, F_GETPATH, path) == 0)
            st_strv_add(&streams, path);
    }
    const char *tty = NULL;
    for (int fd = 0; fd < 3 && !tty; fd++)
        tty = isatty(fd) ? ttyname(fd) : NULL;
    const st_profile_spec p = {.policy = spec->policy,
                               .read = &read,
                               .write = &write_,
                               .tag = d.tag,
                               .workspace = spec->workspace,
                               .git_dir = spec->git_dir,
                               .home = spec->home,
                               .key_dir = key_dir,
                               .private_tmp = d.tmp,
                               .self = self,
                               .tty = tty,
                               .streams = &streams,
                               .proxy_port = proxy_port};
    st_profile_command(&p, &rules, &params);
    build_env(spec, d.tmp, &env);
    if (proxied) {
        /* The proxy gets rules of its own: the network, but none of the user's
         * secrets and nothing to write. */
        st_buf proxy_rules = {0};
        st_strv proxy_params = {0}, prefix = {0};
        st_proxy_env(&env, proxy_port);
        st_profile_proxy(spec->home, key_dir, &proxy_rules, &proxy_params);
        sandbox_argv(&prefix, &proxy_rules, &proxy_params);
        bool ok = st_proxy_start(&proxy, self, &prefix, listener, &spec->policy->net_allow, err);
        listener = -1;
        st_strv_free(&prefix);
        st_strv_free(&proxy_params);
        st_buf_free(&proxy_rules);
        if (!ok)
            goto out;
    }
    if (pipe(st) != 0 || pipe(go) != 0) {
        st_err_set(err, "cannot create a pipe: %s", strerror(errno));
        goto out;
    }
    fcntl(st[0], F_SETFD, FD_CLOEXEC);
    fcntl(go[1], F_SETFD, FD_CLOEXEC);
    char fd_status[16], fd_go[16];
    snprintf(fd_status, sizeof fd_status, "%d", st[1]);
    snprintf(fd_go, sizeof fd_go, "%d", go[0]);
    sandbox_argv(&argv, &rules, &params);
    const char *const enter[] = {self,
                                 "__enter",
                                 fd_status,
                                 fd_go,
                                 d.root,
                                 d.token,
                                 spec->policy->net != ST_NET_ALLOW ? "1" : "0"};
    for (size_t i = 0; i < sizeof enter / sizeof *enter; i++)
        st_strv_add(&argv, enter[i]);
    for (char *const *a = spec->command; *a; a++)
        st_strv_add(&argv, *a);

    if (!(sup = st_supervise_begin(err)))
        goto out;
    st_refusal_filter filter = {.tag = d.tag, .token = d.token, .since = INT64_MAX};
    w.live = st_live_log_start(&filter);
    pid = fork();
    if (pid == 0) {
        st_supervise_child();
        environ = env.v;
        execv(SANDBOX_EXEC, argv.v);
        _exit(127);
    }
    if (pid < 0) {
        st_err_set(err, "cannot start a process: %s", strerror(errno));
        goto out;
    }
    st_supervise_adopt(sup, pid);
    close(st[1]);
    close(go[0]);
    st[1] = go[0] = -1;
    w.status_fd = st[0];
    st[0] = -1;

    /* The command starts only after the sandbox has proved itself. */
    int64_t deadline = st_now_ms() + START_TIMEOUT_MS;
    st_buf_str(&w.said, "");
    while (!ended && w.status_fd >= 0 && strcmp(w.said.p, "ready") != 0 && st_now_ms() < deadline &&
           !st_supervise_stopping(sup))
        ended = step(sup, &w, 200);
    if (!ended && strcmp(w.said.p, "ready") == 0 && !st_supervise_stopping(sup)) {
        /* Refusals up to now came from the checks, not from the command. */
        filter.since = (int64_t)mach_continuous_time();
        st_live_log_filter(w.live, &filter);
        started = write(go[1], "g", 1) == 1;
    }
    if (!started) {
        st_err_set(err, "the sandbox could not be confirmed: %.300s",
                   st_supervise_stopping(sup)       ? "interrupted"
                   : strcmp(w.said.p, "ready") == 0 ? "its process ended early"
                   : w.said.len                     ? w.said.p
                                                    : "macOS did not accept the sandbox rules");
        if (!ended)
            kill(-pid, SIGKILL);
        while (!ended)
            ended = step(sup, &w, 200);
        goto out;
    }
    while (!ended)
        ended = step(sup, &w, -1);
    out->exit_code = st_supervise_status(sup);
    stop_leftovers(&d, pid);

    trigger_markers(&d, self);
    deadline = st_now_ms() + 3000;
    while (!st_live_log_complete(w.live) && st_now_ms() < deadline)
        step(sup, &w, 100);
    st_refusal_tally live = st_live_log_stop(w.live), saved = {0};
    w.live = NULL;
    st_saved_log_read(&filter, began, &saved);
    out->refusal_count_min = st_refusal_minimum(&live, &saved);
    /* Connections that the proxy turned down are refusals as well. */
    const int64_t blocked = st_proxy_stop(&proxy);
    if (out->refusal_count_min >= 0 && blocked > 0)
        out->refusal_count_min += blocked;
out:
    if (w.live)
        st_live_log_stop(w.live);
    st_proxy_stop(&proxy);
    if (listener >= 0)
        close(listener);
    if (sup)
        st_supervise_end(sup);
    const int fds[] = {st[0], st[1], go[0], go[1], w.status_fd};
    for (size_t i = 0; i < sizeof fds / sizeof *fds; i++)
        if (fds[i] >= 0)
            close(fds[i]);
    st_buf_free(&w.said);
    st_buf_free(&rules);
    st_strv_free(&env);
    st_strv_free(&argv);
    st_strv_free(&params);
    st_strv_free(&read);
    st_strv_free(&write_);
    st_strv_free(&streams);
    dirs_free(&d);
    free(key_dir);
    free(self);
    return started;
}

bool st_sandbox_for_git(const char *common_dir, const char *tmp, const char *key_dir,
                        st_strv *prefix, st_err *err) {
    if (!st_sandbox_probe(err))
        return false;
    st_buf rules = {0};
    st_strv params = {0};
    char *keys = resolve(key_dir), *real_tmp = resolve(tmp), *real_dir = resolve(common_dir);
    st_profile_git("stanch-git", real_dir, real_tmp, keys, &rules, &params);
    sandbox_argv(prefix, &rules, &params);
    free(keys);
    free(real_tmp);
    free(real_dir);
    st_strv_free(&params);
    st_buf_free(&rules);
    return true;
}

bool st_sandbox_confine_proxy(st_err *err) {
    (void)err;
    return true; /* it was started under st_profile_proxy() */
}

int st_sandbox_internal(int argc, char **argv) {
    if (strcmp(argv[0], "__enter") == 0)
        return enter(argc - 1, argv + 1);
    if (strcmp(argv[0], "__marker") == 0)
        return mark(argc - 1, argv + 1);
    return ST_EXIT_REFUSED;
}
