/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/gitstate.h"
#include "src/crypto/crypto.h"
#include "stanch/receipt.h"
#include "stanch/tools.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_OUTPUT ((size_t)256 * 1024 * 1024)
#define MAX_STDERR 4096

extern char **environ;

static const st_strv *confine_prefix;
static const char *confine_tmp;
static char *git_file, *git_dirs; /* the Git to run, and the PATH for its helpers */

void st_git_confine(const st_strv *prefix, const char *tmp) {
    confine_prefix = prefix;
    confine_tmp = tmp;
}

bool st_git_find(const char *repo, const st_strv *writable, st_err *err) {
    st_strv workspaces = {0};
    st_tools_add_workspace(&workspaces, ".");
    st_tools_add_workspace(&workspaces, repo);
    for (size_t i = 0; writable && i < writable->n; i++)
        st_tools_add_workspace(&workspaces, writable->v[i]);
    char *file = NULL, *dirs = NULL;
    bool ok = st_tools_find("git", getenv("PATH"), &workspaces, &file, &dirs);
    st_strv_free(&workspaces);
    if (!ok) {
        st_err_set(err, "found no Git in a system folder on PATH, such as /usr/bin. Stanch does "
                        "not run a Git from a folder that a command could have changed");
        return false;
    }
    free(git_file);
    free(git_dirs);
    git_file = file;
    git_dirs = dirs;
    return true;
}

static bool dropped(const char *variable) {
    /* GIT_* could redirect Git. The others could make it load or start other programs. */
    static const char *const prefixes[] = {"GIT_",  "LC_ALL=",        "PATH=", "LD_",
                                           "DYLD_", "DEVELOPER_DIR=", NULL};
    for (const char *const *p = prefixes; *p; p++)
        if (strncmp(variable, *p, strlen(*p)) == 0)
            return true;
    return false;
}

/* Leaves out what would let the caller's environment or stored data change what
 * Git runs or answers. */
static void build_env(st_strv *env, const char *const *extra) {
    for (char **e = environ; *e; e++)
        if (!dropped(*e))
            st_strv_add(env, *e);
    st_strv_take(env, st_asprintf("PATH=%s", git_dirs));
    st_strv_add(env, "LC_ALL=C");
    st_strv_add(env, "GIT_TERMINAL_PROMPT=0");
    st_strv_add(env, "GIT_OPTIONAL_LOCKS=0");
    st_strv_add(env, "GIT_NO_LAZY_FETCH=1");
    st_strv_add(env, "GIT_NO_REPLACE_OBJECTS=1");
    st_strv_add(env, "GIT_GRAFT_FILE=/dev/null");
    for (; extra && *extra; extra++)
        st_strv_add(env, *extra);
}

/* Runs git and returns its exit status, or -1 if it could not be run. */
static int run_git(const char *repo, const char *const *extra_env, const char *const *args,
                   st_buf *out, st_err *err) {
    static const char *const fixed[] = {
        "-c", "core.hooksPath=/dev/null",  "-c", "core.fsmonitor=false",
        "-c", "core.untrackedCache=false", "-c", "core.splitIndex=false",
        NULL};
    if (!git_file && !st_git_find(repo, NULL, err))
        return -1;
    st_strv argv = {0}, env = {0};
    for (size_t i = 0; confine_prefix && i < confine_prefix->n; i++)
        st_strv_add(&argv, confine_prefix->v[i]);
    st_strv_add(&argv, git_file);
    st_strv_add(&argv, "-C");
    st_strv_add(&argv, repo);
    for (const char *const *a = fixed; *a; a++)
        st_strv_add(&argv, *a);
    for (; *args; args++)
        st_strv_add(&argv, *args);
    build_env(&env, extra_env);
    st_buf_str(out, "");

    int op[2] = {-1, -1}, ep[2] = {-1, -1}, status = -1;
    pid_t pid = -1;
    if (pipe(op) == 0 && pipe(ep) == 0)
        pid = fork();
    if (pid == 0) {
        int null = open("/dev/null", O_RDONLY);
        if (null < 0 || dup2(null, 0) < 0 || dup2(op[1], 1) < 0 || dup2(ep[1], 2) < 0)
            _exit(127);
        for (int fd = 3; fd < 256; fd++)
            close(fd);
        environ = env.v;
        execv(argv.v[0], argv.v);
        _exit(127);
    }
    st_strv_free(&argv);
    st_strv_free(&env);
    if (pid < 0) {
        st_err_set(err, "cannot start git: %s", strerror(errno));
        for (int i = 0; i < 2; i++) {
            if (op[i] >= 0)
                close(op[i]);
            if (ep[i] >= 0)
                close(ep[i]);
        }
        return -1;
    }
    close(op[1]);
    close(ep[1]);

    st_buf errs = {0};
    st_buf_str(&errs, "");
    struct pollfd pfd[2] = {{.fd = op[0], .events = POLLIN}, {.fd = ep[0], .events = POLLIN}};
    bool too_big = false, io_error = false;
    while (pfd[0].fd >= 0 || pfd[1].fd >= 0) {
        if (poll(pfd, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            io_error = true;
            break;
        }
        for (int i = 0; i < 2; i++) {
            char chunk[16384];
            if (pfd[i].fd < 0 || !pfd[i].revents)
                continue;
            ssize_t r = read(pfd[i].fd, chunk, sizeof chunk);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0) {
                io_error = io_error || r < 0;
                pfd[i].fd = -1;
            } else if (i == 0 && out->len + (size_t)r > MAX_OUTPUT) {
                too_big = true; /* keep draining so that git can exit */
            } else if (i == 0) {
                st_buf_add(out, chunk, (size_t)r);
            } else if (errs.len < MAX_STDERR) {
                st_buf_add(&errs, chunk, (size_t)r);
            }
        }
    }
    close(op[0]);
    close(ep[0]);
    int ws = 0;
    pid_t w;
    while ((w = waitpid(pid, &ws, 0)) < 0 && errno == EINTR)
        ;
    if (w == pid && WIFEXITED(ws) && !too_big && !io_error)
        status = WEXITSTATUS(ws);
    if (status == 127) {
        st_err_set(err, "git could not be started");
        status = -1;
    } else if (too_big) {
        st_err_set(err, "git produced too much output");
    } else if (status != 0) {
        size_t n = strcspn(errs.p, "\n");
        /* Git's message can quote repository content, so keep it printable. */
        for (size_t i = 0; i < n; i++)
            if ((uint8_t)errs.p[i] < 0x20 || (uint8_t)errs.p[i] > 0x7e)
                errs.p[i] = '?';
        st_err_set(err, "git failed: %.*s", (int)(n < 400 ? n : 400), errs.p);
    }
    st_buf_free(&errs);
    return status;
}

/* Runs git, expects success, and returns its output without the final newline. */
static char *git_line(const char *repo, const char *const *env, const char *const *args,
                      st_err *err) {
    st_buf out = {0};
    if (run_git(repo, env, args, &out, err) != 0) {
        st_buf_free(&out);
        return NULL;
    }
    if (out.len && out.p[out.len - 1] == '\n')
        out.p[--out.len] = '\0';
    return out.p;
}

#define ARGS(...) ((const char *const[]){__VA_ARGS__, NULL})

static bool is_object_id(const char *s) {
    return st_is_hex(s, 40) || st_is_hex(s, 64);
}

bool st_git_create(const char *dir, st_err *err) {
    static const char *const env[] = {"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", NULL};
    char *said = git_line(dir, env, ARGS("init", "-q", "--template="), err);
    free(said);
    return said != NULL;
}

bool st_git_inspect(const char *dir, st_git_state *out, st_err *err) {
    *out = (st_git_state){0};
    st_buf b = {0};
    int rc = run_git(dir, NULL, ARGS("rev-parse", "--is-inside-work-tree"), &b, err);
    bool inside = rc == 0 && strcmp(b.p, "true\n") == 0;
    st_buf_free(&b);
    if (rc < 0)
        return false;
    if (!inside) {
        /* Tell "no repository" apart from "Git refuses to use this one". */
        return rc == 0 || (err && strstr(err->msg, "not a git repository"));
    }
    out->toplevel = git_line(dir, NULL, ARGS("rev-parse", "--show-toplevel"), err);
    if (!out->toplevel)
        return false;
    rc = run_git(dir, NULL, ARGS("rev-parse", "--verify", "--quiet", "HEAD^{commit}"), &b, err);
    if (rc == 0) {
        out->head = st_strndup(b.p, strcspn(b.p, "\n"));
        if (!is_object_id(out->head)) {
            st_err_set(err, "git returned an unexpected commit ID");
            rc = -1;
        }
    }
    st_buf_free(&b);
    if (rc < 0) {
        st_git_state_free(out);
        return false;
    }
    return true;
}

void st_git_state_free(st_git_state *g) {
    free(g->toplevel);
    free(g->head);
    *g = (st_git_state){0};
}

/* ---- Guard ---- */

static void add_file_state(st_buf *b, const char *dir, const char *name) {
    char *path = st_asprintf("%s/%s", dir, name);
    struct stat sb;
    st_buf content = {0};
    if (lstat(path, &sb) != 0) {
        st_buf_str(b, "absent;");
    } else {
        char *id = st_asprintf("%llu:%llu:%o;", (unsigned long long)sb.st_dev,
                               (unsigned long long)sb.st_ino, (unsigned)sb.st_mode);
        st_buf_str(b, id);
        free(id);
        if (S_ISREG(sb.st_mode) &&
            st_read_file(path, ST_RECEIPT_MAX, &content, NULL) == ST_READ_OK) {
            char hash[65];
            st_sha256_hex(content.p, content.len, hash);
            st_buf_str(b, hash);
        }
    }
    st_buf_free(&content);
    free(path);
}

static void guard_hash(const st_git_guard *g, char out[65]) {
    st_buf b = {0};
    add_file_state(&b, g->top, ".git");
    static const char *const files[] = {"config", "config.worktree", "commondir", "gitdir",
                                        "info/attributes"};
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        add_file_state(&b, g->git_dir, files[i]);
        add_file_state(&b, g->common_dir, files[i]);
    }
    st_sha256_hex(b.p, b.len, out);
    st_buf_free(&b);
}

bool st_git_guard_begin(const char *toplevel, st_git_guard *g, st_err *err) {
    *g = (st_git_guard){.top = st_strdup(toplevel)};
    g->git_dir = git_line(toplevel, NULL, ARGS("rev-parse", "--absolute-git-dir"), err);
    if (g->git_dir)
        g->common_dir = git_line(
            toplevel, NULL, ARGS("rev-parse", "--path-format=absolute", "--git-common-dir"), err);
    if (!g->common_dir) {
        st_git_guard_free(g);
        return false;
    }
    guard_hash(g, g->hash);
    return true;
}

bool st_git_guard_unchanged(const st_git_guard *g) {
    char now[65];
    guard_hash(g, now);
    return strcmp(now, g->hash) == 0;
}

void st_git_guard_free(st_git_guard *g) {
    free(g->git_dir);
    free(g->common_dir);
    free(g->top);
    *g = (st_git_guard){0};
}

void st_git_identity(const char *dir, st_buf *config) {
    /* The real files for these cannot be read inside, which Git would report. */
    st_buf_str(config, "[core]\n\texcludesFile = /dev/null\n\tattributesFile = /dev/null\n");
    static const char *const keys[] = {"name", "email"};
    st_buf_str(config, "[user]\n");
    for (size_t i = 0; i < 2; i++) {
        char *key = st_asprintf("user.%s", keys[i]);
        st_buf v = {0};
        if (run_git(dir, NULL, ARGS("config", "--get", key), &v, NULL) == 0) {
            st_buf_str(config, "\t");
            st_buf_str(config, keys[i]);
            st_buf_str(config, " = \"");
            for (const char *p = v.p; *p && *p != '\n'; p++) {
                if (*p == '"' || *p == '\\')
                    st_buf_ch(config, '\\');
                st_buf_ch(config, *p);
            }
            st_buf_str(config, "\"\n");
        }
        st_buf_free(&v);
        free(key);
    }
}

/* The command is fixed by docs/receipt-spec.md. The extra options cancel user
 * settings that could otherwise change the output. */
static bool hash_trees(const char *repo, const char *const *env, const char *from, const char *to,
                       char out[65], st_err *err) {
    st_buf b = {0};
    int rc = run_git(repo, env,
                     ARGS("diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-abbrev",
                          "--no-relative", "--ignore-submodules=none", "-O/dev/null", from, to,
                          "--", ".", ":(exclude,top)" ST_RECEIPT_FILE, ":(exclude,top).stanch"),
                     &b, err);
    if (rc == 0)
        st_sha256_hex(b.p, b.len, out);
    st_buf_free(&b);
    return rc == 0;
}

/* --- Temporary index and object store --- */

static int remove_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb, (void)type, (void)ftw;
    return remove(path);
}

/* GIT_ALTERNATE_OBJECT_DIRECTORIES is a ':' separated list with C-style quoting. */
static char *quoted_alternate(const char *path) {
    st_buf b = {0};
    st_buf_str(&b, "GIT_ALTERNATE_OBJECT_DIRECTORIES=\"");
    for (; *path; path++) {
        if (*path == '\n') {
            st_buf_str(&b, "\\n");
            continue;
        }
        if (*path == '"' || *path == '\\')
            st_buf_ch(&b, '\\');
        st_buf_ch(&b, *path);
    }
    st_buf_ch(&b, '"');
    return b.p;
}

static bool hash_with_temp(const char *repo, const char *head, const char *tmp, char out[65],
                           st_err *err) {
    /* A sparse checkout would make every absent file look deleted. */
    st_buf sparse = {0};
    int rc = run_git(repo, NULL, ARGS("config", "--type=bool", "--get", "core.sparseCheckout"),
                     &sparse, err);
    bool is_sparse = rc == 0 && strcmp(sparse.p, "true\n") == 0;
    st_buf_free(&sparse);
    if (rc != 0 && rc != 1)
        return false;
    if (is_sparse) {
        st_err_set(err, "sparse checkouts are not supported");
        return false;
    }
    char *objects = git_line(
        repo, NULL, ARGS("rev-parse", "--path-format=absolute", "--git-path", "objects"), err);
    if (!objects)
        return false;
    char *tmp_objects = st_asprintf("%s/objects", tmp);
    char *env_index = st_asprintf("GIT_INDEX_FILE=%s/index", tmp);
    char *env_objects = st_asprintf("GIT_OBJECT_DIRECTORY=%s", tmp_objects);
    char *env_alt = quoted_alternate(objects);
    const char *const env[] = {env_index, env_objects, env_alt, NULL};
    char *tree = NULL, *r1 = NULL, *r2 = NULL;
    bool ok = mkdir(tmp_objects, 0700) == 0;
    if (!ok)
        st_err_set(err, "cannot create a temporary directory: %s", strerror(errno));
    ok = ok && (r1 = git_line(repo, env, ARGS("read-tree", head), err)) != NULL;
    /* The receipt paths are left out of the hash, so they need not be read either.
     * Other runs write receipts there at any moment, which would make Git stumble
     * over files that come and go. */
    ok = ok && (r2 = git_line(repo, env,
                              ARGS("-c", "core.safecrlf=false", "-c", "add.ignoreErrors=false",
                                   "-c", "advice.addEmbeddedRepo=false", "add", "-A", "--", ".",
                                   ":(exclude,top)" ST_RECEIPT_FILE, ":(exclude,top).stanch"),
                              err)) != NULL;
    ok = ok && (tree = git_line(repo, env, ARGS("write-tree"), err)) != NULL;
    ok = ok && hash_trees(repo, env, head, tree, out, err);
    free(r1);
    free(r2);
    free(tree);
    free(env_alt);
    free(env_objects);
    free(env_index);
    free(tmp_objects);
    free(objects);
    return ok;
}

bool st_git_hash_worktree(const char *repo, const char *head, char out[65], st_err *err) {
    if (!is_object_id(head)) {
        st_err_set(err, "not a full commit ID");
        return false;
    }
    char *top = git_line(repo, NULL, ARGS("rev-parse", "--show-toplevel"), err);
    if (!top)
        return false;
    const char *base = confine_tmp ? confine_tmp : getenv("TMPDIR");
    char *tmp = st_asprintf("%s/stanch-XXXXXX", base && base[0] == '/' ? base : "/tmp");
    bool ok = false;
    if (!mkdtemp(tmp)) {
        st_err_set(err, "cannot create a temporary directory: %s", strerror(errno));
    } else {
        ok = hash_with_temp(top, head, tmp, out, err);
        nftw(tmp, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
    }
    free(tmp);
    free(top);
    return ok;
}

bool st_git_hash_commits(const char *repo, const char *from, const char *to, char out[65],
                         st_err *err) {
    if (!is_object_id(from) || !is_object_id(to)) {
        st_err_set(err, "not a full commit ID");
        return false;
    }
    return hash_trees(repo, NULL, from, to, out, err);
}

char *st_git_resolve_commit(const char *repo, const char *rev, st_err *err) {
    char *spec = st_asprintf("%s^{commit}", rev);
    char *id = git_line(repo, NULL,
                        ARGS("rev-parse", "--verify", "--quiet", "--end-of-options", spec), err);
    free(spec);
    if (id && is_object_id(id))
        return id;
    free(id);
    st_err_set(err, "commit %.100s was not found (a shallow clone needs its full history)", rev);
    return NULL;
}

char *st_git_merge_base(const char *repo, const char *a, const char *b, st_err *err) {
    char *id = git_line(repo, NULL, ARGS("merge-base", a, b), err);
    if (id && is_object_id(id))
        return id;
    free(id);
    st_err_set(err, "the base and head commits have no common ancestor in this clone");
    return NULL;
}

int st_git_is_ancestor(const char *repo, const char *old, const char *new_, st_err *err) {
    st_buf b = {0};
    int rc = run_git(repo, NULL, ARGS("merge-base", "--is-ancestor", old, new_), &b, err);
    st_buf_free(&b);
    return rc == 0 ? 1 : rc == 1 ? 0 : -1;
}

/* Receipt archives: .stanch/receipts/<sha256>.json and .stanch/mcp/<name>.json */
static bool is_receipt_path(const char *path) {
    if (strcmp(path, ST_RECEIPT_FILE) == 0)
        return true;
    static const char archive[] = ST_ARCHIVE_DIR "/", mcp[] = ".stanch/mcp/";
    size_t n = strlen(path);
    if (n < 5 || strcmp(path + n - 5, ".json") != 0)
        return false;
    if (strncmp(path, archive, sizeof archive - 1) == 0)
        return n == sizeof archive - 1 + 64 + 5 &&
               strspn(path + sizeof archive - 1, "0123456789abcdef") == 64;
    return strncmp(path, mcp, sizeof mcp - 1) == 0 && !strchr(path + sizeof mcp - 1, '/');
}

bool st_git_check_excluded(const char *repo, const char *from, const char *to, bool *clean,
                           st_err *err) {
    st_buf b = {0};
    int rc = run_git(repo, NULL,
                     ARGS("diff-tree", "-r", "-z", "--raw", "--no-renames", "--no-abbrev",
                          "--no-relative", "--ignore-submodules=none", from, to, "--",
                          ":(top)" ST_RECEIPT_FILE, ":(top).stanch"),
                     &b, err);
    if (rc != 0) {
        st_buf_free(&b);
        return false;
    }
    *clean = true;
    /* Each record is ":<old mode> <new mode> <old id> <new id> <status>\0<path>\0". */
    const char *p = b.p, *end = b.p + b.len;
    while (p < end && *clean) {
        const char *path = p + strlen(p) + 1;
        if (strlen(p) < 15 || path >= end) {
            *clean = false;
            break;
        }
        const char *new_mode = p + 8;
        bool deleted = strncmp(new_mode, "000000", 6) == 0;
        bool plain_file = strncmp(new_mode, "100644", 6) == 0;
        if (!deleted && !(plain_file && is_receipt_path(path))) {
            char shown[121];
            size_t n = 0;
            for (; n < sizeof shown - 1 && path[n]; n++)
                shown[n] = path[n] >= 0x20 && path[n] < 0x7f ? path[n] : '?';
            shown[n] = '\0';
            st_err_set(err, "%s is not a receipt, and this path is not covered by the hash", shown);
            *clean = false;
        }
        p = path + strlen(path) + 1;
    }
    st_buf_free(&b);
    return true;
}
