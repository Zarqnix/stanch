/* SPDX-License-Identifier: Apache-2.0 */
/* Linux backend, the part outside the sandbox: decides what the command may see,
 * starts it and tidies up (DESIGN.md section 6.2). */
#include "linux.h"
#include "protect.h"
#include "sandbox.h"
#include "src/net/proxy.h"
#include "src/supervise.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define SELF "/proc/self/exe"
#define START_TIMEOUT_MS 30000
#define APPARMOR_SWITCH "/proc/sys/kernel/apparmor_restrict_unprivileged_userns"

extern char **environ;

/* ---- Is this system able to do it? ---- */

char *st_sandbox_version(void) {
    struct utsname u;
    const long abi = st_landlock_abi();
    return st_asprintf("ABI %ld, kernel %s", abi > 0 ? abi : 0L,
                       uname(&u) == 0 ? u.release : "unknown");
}

char *st_sandbox_describe(void) {
    char *v = st_sandbox_version();
    char *s = st_asprintf("landlock (%s)", v);
    free(v);
    return s;
}

static bool file_says(const char *path, char expected) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    char c = 0;
    bool yes = fd >= 0 && read(fd, &c, 1) == 1 && c == expected;
    if (fd >= 0)
        close(fd);
    return yes;
}

/* Explains why user namespaces do not work, and what to do about it. */
static void explain_namespaces(const st_step *step, st_err *err) {
    if (file_says(APPARMOR_SWITCH, '1'))
        st_err_set(err,
                   "AppArmor does not let this copy of Stanch create a sandbox. Install Stanch "
                   "in /usr/local/bin with its AppArmor profile: see docs/install-linux.md");
    else if (file_says("/proc/sys/kernel/unprivileged_userns_clone", '0') ||
             file_says("/proc/sys/user/max_user_namespaces", '0'))
        st_err_set(err, "unprivileged user namespaces are switched off on this system");
    else
        st_err_set(err, "cannot %s: %s", step->what, strerror(step->code));
}

bool st_sandbox_probe(st_err *err) {
    if (geteuid() == 0) {
        st_err_set(err, "run Stanch as an ordinary user, not as root");
        return false;
    }
    const long abi = st_landlock_abi();
    if (abi < ST_LANDLOCK_MIN) {
        if (abi > 0)
            st_err_set(err,
                       "this kernel is too old: it has Landlock version %ld, and Stanch needs "
                       "version %d (Linux 6.2)",
                       abi, ST_LANDLOCK_MIN);
        else
            st_err_set(err,
                       "Landlock is not available (%s): Stanch needs Linux 6.2 or later with "
                       "Landlock enabled",
                       strerror(errno));
        return false;
    }
    /* Asking is not enough. On Ubuntu 24.04 a user namespace can be created, but
     * without the powers that are needed in it. */
    int p[2];
    st_step step = {"start a process", errno};
    if (pipe2(p, O_CLOEXEC) != 0) {
        st_err_set(err, "cannot create a pipe: %s", strerror(errno));
        return false;
    }
    pid_t pid = fork();
    if (pid == 0) {
        bool ok = st_ns_enter(CLONE_NEWNS, &step);
        if (ok && mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
            ok = st_failed(&step, "separate the mounts");
        if (!ok)
            (void)!write(p[1], &step, sizeof step); /* the text is at the same address there */
        _exit(ok ? 0 : 1);
    }
    close(p[1]);
    int ws = -1;
    while (pid > 0 && waitpid(pid, &ws, 0) < 0 && errno == EINTR)
        ;
    bool ok = pid > 0 && ws == 0;
    if (!ok) {
        (void)!read(p[0], &step, sizeof step);
        explain_namespaces(&step, err);
    }
    close(p[0]);
    return ok;
}

/* ---- Private directory ---- */

static int remove_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb, (void)type, (void)ftw;
    (void)remove(path); /* carry on, to remove as much as possible */
    return 0;
}

/* The command may have locked directories that now have to be removed. */
static int unlock_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb, (void)ftw;
    if (type == FTW_D || type == FTW_DNR)
        (void)chmod(path, 0700);
    return 0;
}

static bool make_file(const char *dir, const char *name, const char *text, mode_t mode) {
    char *path = st_asprintf("%s/%s", dir, name);
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    bool ok =
        fd >= 0 && write(fd, text, strlen(text)) == (ssize_t)strlen(text) && fchmod(fd, mode) == 0;
    if (fd >= 0)
        close(fd);
    free(path);
    return ok;
}

static bool make_dir(const char *dir, const char *name, mode_t mode) {
    char *path = st_asprintf("%s/%s", dir, name);
    bool ok = mkdir(path, 0700) == 0 && chmod(path, mode) == 0;
    free(path);
    return ok;
}

/* Everything that exists only for one run. */
typedef struct {
    char *root;
    char token[33];
    st_shields shields;
    st_placeholders placeholders;
    st_plan plan;
} session;

static bool make_private(session *s, st_err *err) {
    uint8_t rnd[16];
    st_random(rnd, sizeof rnd);
    st_hex(rnd, sizeof rnd, s->token);
    const char *base = getenv("TMPDIR");
    char *made = st_asprintf("%s/stanch-XXXXXX", base && base[0] == '/' ? base : "/tmp");
    bool ok = mkdtemp(made) != NULL && (s->root = realpath(made, NULL)) != NULL;
    free(made);
    if (ok) {
        char *check = st_asprintf("tmp/.stanch-%s", s->token);
        char *in_check = st_asprintf("%s/%s", s->root, check);
        ok = make_dir(s->root, "new", 0700) && make_dir(s->root, "tmp", 01777) &&
             make_dir(s->root, "vartmp", 01777) && make_dir(s->root, "run", 0755) &&
             make_dir(s->root, "blank-dir", 0) && make_file(s->root, "blank-file", "", 0) &&
             make_file(s->root, "outside", "x\n", 0600) && make_dir(s->root, check, 0700) &&
             make_file(in_check, "secret", "x\n", 0600) && make_file(in_check, "kept", "x\n", 0600);
        free(in_check);
        free(check);
    }
    if (!ok)
        st_err_set(err, "cannot create a private directory: %s", strerror(errno));
    return ok;
}

static void end_session(session *s) {
    st_placeholders_remove(&s->placeholders);
    if (s->root) {
        nftw(s->root, unlock_entry, 16, FTW_PHYS);
        nftw(s->root, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
    }
    free(s->root);
    st_shields_free(&s->shields);
    st_plan_free(&s->plan);
}

/* ---- The plan ---- */

static bool covered(const st_strv *list, const char *path) {
    for (size_t i = 0; i < list->n; i++) {
        size_t n = strlen(list->v[i]);
        if (strncmp(path, list->v[i], n) == 0 && (path[n] == '\0' || path[n] == '/'))
            return true;
    }
    return false;
}

/* What ordinary programs need from the system. Not /home, /run, /sys or /var. */
static void add_system(st_strv *read, st_strv *links) {
    static const char *const dirs[] = {"/usr",   "/bin",    "/sbin", "/lib", "/lib32",
                                       "/lib64", "/libx32", "/etc",  "/opt"};
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) {
        struct stat sb;
        char target[PATH_MAX];
        ssize_t n;
        if (lstat(dirs[i], &sb) != 0)
            continue;
        if (S_ISDIR(sb.st_mode)) {
            st_strv_add(read, dirs[i]);
        } else if (S_ISLNK(sb.st_mode) && (n = readlink(dirs[i], target, sizeof target - 1)) > 0) {
            target[n] = '\0';
            st_strv_add(links, dirs[i]);
            st_strv_add(links, target);
        }
    }
}

/* Adds the paths of a policy. They were resolved before. If one leads elsewhere now,
 * something is changing it at this moment. */
static bool add_allowed(const st_strv *from, st_strv *to, st_err *err) {
    for (size_t i = 0; i < from->n; i++) {
        char *real = realpath(from->v[i], NULL);
        const bool same = real && strcmp(real, from->v[i]) == 0;
        if (!same)
            st_err_set(err,
                       real ? "the policy allows %.300s, which is being changed"
                            : "the policy allows %.300s, which does not exist",
                       from->v[i]);
        free(real);
        if (!same)
            return false;
        st_strv_add(to, from->v[i]);
    }
    return true;
}

/* Sorts a list and drops what is inside another entry, or inside `wider`. */
static void tidy(st_strv *list, const st_strv *wider) {
    st_strv kept = {0};
    st_strv_sort_unique(list);
    for (size_t i = 0; i < list->n; i++)
        if (!covered(&kept, list->v[i]) && !(wider && covered(wider, list->v[i])))
            st_strv_add(&kept, list->v[i]);
    st_strv_free(list);
    *list = kept;
}

static bool scan_all(session *s, const st_sandbox_spec *spec, st_err *err) {
    const st_policy *policy = spec->policy;
    for (int writable = 0; writable < 2; writable++) {
        const st_strv *list = writable ? &s->plan.write : &s->plan.read;
        for (size_t i = 0; i < list->n; i++) {
            const char *path = list->v[i];
            const bool ws = strcmp(path, spec->workspace) == 0;
            /* The system's own directories hold no one's secrets. */
            if (!ws && !st_strv_has(&policy->read, path) && !st_strv_has(&policy->write, path) &&
                !st_strv_has(&s->plan.links, path))
                continue;
            if (!st_shields_scan(path, writable, ws ? &policy->env_templates : NULL, &s->shields,
                                 err))
                return false;
        }
    }
    return true;
}

static bool make_plan(session *s, const st_sandbox_spec *spec, st_err *err) {
    static const char *const secrets[] = {".aws", ".gnupg", ".kube", ".ssh"};
    const st_policy *policy = spec->policy;
    st_plan *p = &s->plan;
    st_buf ignore = {0}, git = {0};
    st_strv_add(policy->workspace_writable ? &p->write : &p->read, spec->workspace);
    if (spec->git_dir)
        st_strv_add(&p->read, spec->git_dir);
    add_system(&p->read, &p->links);
    if (!add_allowed(&policy->read, &p->read, err) || !add_allowed(&policy->write, &p->write, err))
        return false;
    /* A path that goes through a link of the system keeps working as one. */
    for (size_t i = 0; i < policy->links.n; i++)
        st_strv_add(&p->links, policy->links.v[i]);
    /* Name servers are often described outside /etc. */
    char *resolver = policy->net == ST_NET_NONE ? NULL : realpath("/etc/resolv.conf", NULL);
    if (resolver)
        st_strv_take(&p->read, resolver);
    tidy(&p->write, NULL);
    tidy(&p->read, &p->write);

    bool ok = scan_all(s, spec, err) &&
              (!policy->workspace_writable ||
               st_placeholders_make(spec->workspace, &s->placeholders, &s->shields, &ignore, err));
    if (ok) {
        /* Later settings win, so this replaces the ignore file named above it. */
        st_buf_str(&git, spec->git_config ? spec->git_config : "");
        st_buf_str(&git, "[core]\n\texcludesFile = " ST_RUN_DIR "/gitignore\n");
        char *run = st_asprintf("%s/run", s->root);
        ok = make_file(run, "gitconfig", git.p, 0644) &&
             make_file(run, "gitignore", ignore.p ? ignore.p : "", 0644);
        free(run);
        if (!ok)
            st_err_set(err, "cannot write Git's settings: %s", strerror(errno));
    }
    for (size_t i = 0; i < s->shields.n; i++) {
        const st_shield *one = &s->shields.v[i];
        const char kind = one->kind == ST_SHIELD_SECRET   ? 's'
                          : one->kind == ST_SHIELD_PINNED ? 'p'
                                                          : 'r';
        if (!one->link)
            st_strv_take(&p->shields, st_asprintf("%c%s", kind, one->path));
    }
    st_strv_take(&p->shields, st_asprintf("s" ST_CANARY_DIR "%s/secret", s->token));
    st_strv_take(&p->shields, st_asprintf("r" ST_CANARY_DIR "%s/kept", s->token));
    /* Sorted by kind first: what is pinned, then what is read-only, then secrets.
     * Within a kind, directories come before their contents. */
    st_strv_sort_unique(&p->shields);
    for (size_t i = 0; i < sizeof secrets / sizeof *secrets; i++)
        st_strv_take(&p->hidden, st_asprintf("%s/%s", spec->home, secrets[i]));
    char *keys = realpath(spec->key_dir, NULL);
    st_strv_take(&p->hidden, keys ? keys : st_strdup(spec->key_dir));

    for (char **e = environ; *e; e++) {
        char *name = st_strndup(*e, strcspn(*e, "="));
        if (st_policy_env_allowed(policy, name))
            st_strv_add(&p->env, *e);
        free(name);
    }
    st_strv_add(&p->env, "TMPDIR=/tmp");
    if (spec->git_config && !st_policy_env_allowed(policy, "GIT_CONFIG_GLOBAL"))
        st_strv_add(&p->env, "GIT_CONFIG_GLOBAL=" ST_RUN_DIR "/gitconfig");
    for (char *const *a = spec->command; *a; a++)
        st_strv_add(&p->command, *a);
    char *cwd = realpath(".", NULL);
    st_strv_add(&p->settings, s->root);
    st_strv_add(&p->settings, cwd ? cwd : spec->workspace);
    st_strv_add(&p->settings, spec->home);
    st_strv_add(&p->settings, s->token);
    free(cwd);
    /* With an allowlist as well: the proxy is reached through a port that the
     * helper opens inside the empty network. */
    p->no_network = policy->net != ST_NET_ALLOW;
    p->count = spec->count;
    st_buf_free(&ignore);
    st_buf_free(&git);
    return ok;
}

/* The plan goes through memory that only the helper can read. */
static int store_plan(const st_plan *p) {
    st_buf b = {0};
    st_plan_write(p, &b);
    int fd = memfd_create("stanch-plan", MFD_CLOEXEC);
    size_t done = 0;
    while (fd >= 0 && done < b.len) {
        ssize_t w = write(fd, b.p + done, b.len - done);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            close(fd);
            fd = -1;
            break;
        }
        done += (size_t)w;
    }
    st_buf_free(&b);
    return fd;
}

/* ---- Running ---- */

typedef struct {
    int fd;
    st_buf said;
} watch;

static void on_readable(void *ctx, int index) {
    (void)index;
    watch *w = ctx;
    char b[256];
    ssize_t r = read(w->fd, b, sizeof b);
    if (r > 0 && w->said.len < 4096) {
        st_buf_add(&w->said, b, (size_t)r);
    } else if (r == 0 || (r < 0 && errno != EINTR)) {
        close(w->fd);
        w->fd = -1;
    }
}

static bool step(st_supervisor *sup, watch *w, int timeout_ms) {
    const int fds[] = {w->fd};
    return st_supervise_step(sup, fds, 1, on_readable, w, timeout_ms);
}

static pid_t start_helper(int status, int go, int plan, int door) {
    char a[4][16] = {"", "", "", "-"};
    snprintf(a[0], sizeof a[0], "%d", status);
    snprintf(a[1], sizeof a[1], "%d", go);
    snprintf(a[2], sizeof a[2], "%d", plan);
    if (door >= 0)
        snprintf(a[3], sizeof a[3], "%d", door);
    char *const argv[] = {(char[]){"stanch"}, (char[]){"__enter"}, a[0], a[1], a[2], a[3], NULL};
    pid_t pid = fork();
    if (pid == 0) {
        st_supervise_child();
        fcntl(status, F_SETFD, 0);
        fcntl(go, F_SETFD, 0);
        fcntl(plan, F_SETFD, 0);
        if (door >= 0)
            fcntl(door, F_SETFD, 0);
        /* Without the environment, which could name libraries to load. */
        char *const none[] = {NULL};
        execve(SELF, argv, none);
        _exit(ST_EXIT_REFUSED);
    }
    return pid;
}

/* Every process has ended, so nothing can interfere with this. Returns true if
 * the command left files that other programs would act on, or if that could not
 * be ruled out. They cannot be refused while the command runs (DESIGN.md 6.2). */
static bool tidy_writable(session *s) {
    st_strv renamed = {0};
    bool unsure = false;
    st_placeholders_remove(&s->placeholders);
    for (size_t i = 0; i < s->plan.write.n; i++) {
        st_err err = {{0}};
        if (st_shields_sweep(s->plan.write.v[i], &s->shields, &renamed, &err))
            continue;
        fprintf(stderr, "stanch: %s could not be checked completely: %s\n", s->plan.write.v[i],
                err.msg);
        unsure = true;
    }
    for (size_t i = 0; i < renamed.n; i++) {
        for (char *c = renamed.v[i]; *c; c++)
            if ((unsigned char)*c < 0x20 || (unsigned char)*c > 0x7e)
                *c = '?';
        fprintf(stderr,
                "stanch: the command created %s, which other programs would act on. It was "
                "renamed to %s.stanch-blocked\n",
                renamed.v[i], strrchr(renamed.v[i], '/') + 1);
    }
    const bool planted = unsure || renamed.n > 0;
    st_strv_free(&renamed);
    return planted;
}

bool st_sandbox_run(const st_sandbox_spec *spec, st_sandbox_result *out, st_err *err) {
    *out = (st_sandbox_result){.refusal_count = -1, .refusal_count_min = -1};
    session s = {0};
    watch w = {.fd = -1};
    int status[2] = {-1, -1}, go[2] = {-1, -1}, door[2] = {-1, -1}, plan = -1;
    const bool proxied = spec->policy->net == ST_NET_ALLOWLIST;
    st_proxy proxy = {.pid = -1, .report = -1};
    bool started = false, ended = false;
    st_supervisor *sup = NULL;
    pid_t pid = -1;
    st_buf_str(&w.said, "");

    if (!make_private(&s, err) || !make_plan(&s, spec, err))
        goto out;
    plan = store_plan(&s.plan);
    if (plan < 0 || pipe2(status, O_CLOEXEC) != 0 || pipe2(go, O_CLOEXEC) != 0 ||
        (proxied && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, door) != 0)) {
        st_err_set(err, "cannot prepare the sandbox: %s", strerror(errno));
        goto out;
    }
    if (!(sup = st_supervise_begin(err)))
        goto out;
    pid = start_helper(status[1], go[0], plan, door[1]);
    if (pid < 0) {
        st_err_set(err, "cannot start a process: %s", strerror(errno));
        goto out;
    }
    st_supervise_adopt(sup, pid);
    close(status[1]);
    close(go[0]);
    status[1] = go[0] = -1;
    if (proxied) {
        /* The helper hands over a port inside its network. If it failed before
         * that, its message arrives below. */
        close(door[1]);
        door[1] = -1;
        int listener = st_fd_take(door[0]);
        st_err why;
        if (listener >= 0 &&
            !st_proxy_start(&proxy, SELF, NULL, listener, &spec->policy->net_allow, &why))
            fprintf(stderr, "stanch: %s\n", why.msg);
    }
    w.fd = status[0];
    status[0] = -1;

    /* The command starts only after the sandbox has proved itself. */
    const int64_t deadline = st_now_ms() + START_TIMEOUT_MS;
    while (!ended && w.fd >= 0 && !strchr(w.said.p, '\n') && st_now_ms() < deadline &&
           !st_supervise_stopping(sup))
        ended = step(sup, &w, 200);
    if (!ended && w.said.p[0] == 'R' && !st_supervise_stopping(sup) && (!proxied || proxy.pid > 0))
        started = write(go[1], st_supervise_has_terminal(sup) ? "G" : "g", 1) == 1;
    if (!started) {
        if (!ended)
            kill(-pid, SIGKILL);
        while (!ended || w.fd >= 0)
            ended = step(sup, &w, 200) || ended;
        w.said.p[strcspn(w.said.p, "\n")] = '\0';
        st_err_set(err, "the sandbox could not be confirmed: %.300s",
                   st_supervise_stopping(sup) ? "interrupted"
                   : w.said.p[0] == 'E'       ? w.said.p + 1
                   : w.said.p[0] == 'R'       ? "the proxy could not be started"
                                              : "its process ended early");
        goto out;
    }
    while (!ended)
        ended = step(sup, &w, -1);
    while (w.fd >= 0) /* the last message can arrive together with the end */
        step(sup, &w, 1000);
    out->exit_code = st_supervise_status(sup);
    const char *count = strstr(w.said.p, "\nC");
    if (spec->count && count)
        out->refusal_count = out->refusal_count_min = strtoll(count + 2, NULL, 10);
    if (proxied) {
        /* Connections that the proxy turned down are refusals as well. Without its
         * number, the count would be too low. */
        const int64_t blocked = st_proxy_stop(&proxy);
        if (out->refusal_count >= 0)
            out->refusal_count = out->refusal_count_min =
                blocked >= 0 ? out->refusal_count + blocked : -1;
    }
    out->planted = tidy_writable(&s);
out:
    if (sup)
        st_supervise_end(sup);
    st_proxy_stop(&proxy);
    const int fds[] = {status[0], status[1], go[0], go[1], door[0], door[1], w.fd, plan};
    for (size_t i = 0; i < sizeof fds / sizeof *fds; i++)
        if (fds[i] >= 0)
            close(fds[i]);
    st_buf_free(&w.said);
    end_session(&s);
    return started;
}

bool st_sandbox_for_git(const char *common_dir, const char *tmp, const char *key_dir,
                        st_strv *prefix, st_err *err) {
    if (!st_sandbox_probe(err))
        return false;
    st_strv_add(prefix, SELF);
    st_strv_add(prefix, "__git");
    st_strv_add(prefix, tmp);
    st_strv_take(prefix, st_asprintf("%s/lfs", common_dir));
    st_strv_add(prefix, key_dir);
    return true;
}
