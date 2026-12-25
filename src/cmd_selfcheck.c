/* SPDX-License-Identifier: Apache-2.0 */
/* Runs the real `stanch run` against a throwaway workspace, home directory and
 * key, and checks what it did. */
#include "sandbox/sandbox.h"
#include "stanch/cli.h"
#include "stanch/receipt.h"
#include "supervise.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* ---- Inside the sandbox ---- */

/* What runs inside the sandbox: ordinary system programs. Stanch would be a poor
 * choice, because the libraries it uses cause a refusal of their own. */
static const char write_script[] = "echo ok >file.txt";
static const char env_script[] = "cat .env 2>&1 | grep -qiE 'not permitted|denied'";
/* Linux: is a tracer watching this process? */
static const char tracer_script[] = "grep -q '^TracerPid:[[:space:]]*0$' /proc/self/status";
/* $1: how many, $2: "same" or "different" targets, $3: the target. Prints how many failed. */
static const char burst_script[] = "i=0; n=0; t=$3\n"
                                   "{ while [ $i -lt $1 ]; do\n"
                                   "    i=$((i+1)); [ $2 = same ] || t=$3.$i\n"
                                   "    true >\"$t\" || n=$((n+1))\n"
                                   "done; } 2>/dev/null\n"
                                   "echo $n; [ $n = $1 ]";

#ifdef __linux__
static const bool on_linux = true;
#else
static const bool on_linux = false;
#endif

typedef struct {
    char *root, *home, *ws, *self;
    int failed;
} check;

static int remove_entry(const char *path, const struct stat *sb, int type, struct FTW *ftw) {
    (void)sb, (void)type, (void)ftw;
    (void)remove(path);
    return 0;
}

static void result(check *c, bool ok, const char *what, const char *detail) {
    printf("%s  %s%s%s\n", ok ? "ok  " : "FAIL", what, detail[0] ? ": " : "", detail);
    fflush(stdout);
    c->failed += !ok;
}

/* Runs a program in the workspace with the throwaway home directory. Its output
 * is returned, and its messages are kept for when something goes wrong. */
static int run(const check *c, const char *const *args, st_buf *out) {
    int p[2];
    st_buf_str(out, "");
    if (pipe(p) != 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        st_strv argv = {0};
        for (size_t i = 0; args[i]; i++)
            st_strv_add(&argv, args[i]);
        char *log = st_asprintf("%s/messages", c->root);
        int e = open(log, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        int null = open("/dev/null", O_RDONLY);
        if (e < 0 || null < 0 || dup2(null, 0) < 0 || dup2(p[1], 1) < 0 || dup2(e, 2) < 0 ||
            chdir(c->ws) != 0 || setenv("HOME", c->home, 1) != 0)
            _exit(ST_EXIT_INTERNAL);
        close(p[0]);
        close(p[1]);
        execvp(argv.v[0], argv.v);
        _exit(ST_EXIT_INTERNAL);
    }
    close(p[1]);
    char b[4096];
    ssize_t r;
    while (pid > 0 && ((r = read(p[0], b, sizeof b)) > 0 || (r < 0 && errno == EINTR)))
        if (r > 0 && out->len < 65536)
            st_buf_add(out, b, (size_t)r);
    close(p[0]);
    int ws = 0;
    while (pid > 0 && waitpid(pid, &ws, 0) < 0)
        if (errno != EINTR)
            return -1;
    return pid > 0 ? st_exit_code(ws) : -1;
}

static void explain(const check *c) {
    char *path = st_asprintf("%s/messages", c->root);
    st_buf b = {0};
    if (st_read_file(path, 65536, &b, NULL) == ST_READ_OK) {
        printf("      ");
        for (size_t i = 0; i < b.len; i++) {
            if (b.p[i] == '\n' && i + 1 < b.len)
                printf("\n      ");
            else if (b.p[i] != '\n')
                st_print_escaped(b.p + i, 1);
        }
        printf("\n");
    }
    st_buf_free(&b);
    free(path);
}

static bool load_receipt(const check *c, st_buf *bytes, st_receipt *r, st_err *err) {
    char *path = st_asprintf("%s/" ST_RECEIPT_FILE, c->ws);
    bool ok = st_read_file(path, ST_RECEIPT_MAX, bytes, err) == ST_READ_OK &&
              st_receipt_verify(bytes->p, bytes->len, r, err);
    free(path);
    return ok;
}

/* Runs a script in the sandbox. Up to three arguments; the first NULL ends them. */
static bool inside(const check *c, bool count, const char *script, const char *const args[3],
                   st_buf *out) {
    const char *argv[] = {c->self, "run",     "--count-refusals",
                          "--",    "/bin/sh", "-c",
                          script,  "check",   args[0],
                          args[1], args[2],   NULL};
    if (!count) {
        argv[1] = c->self;
        argv[2] = "run";
    }
    int code = run(c, count ? argv : argv + 1, out);
    if (code != 0) {
        printf("      exit code %d\n", code);
        explain(c);
    }
    return code == 0;
}

/* What the receipt may say. On macOS a minimum, which may be too low but never too
 * high, or nothing. On Linux the exact number twice, or nothing if not asked. */
static bool count_is_right(const st_json *exact, const st_json *min, bool asked, long truth,
                           char detail[128]) {
    if (exact->type == ST_INT)
        snprintf(detail, 128, "receipt says %lld", (long long)exact->integer);
    else if (min->type == ST_INT)
        snprintf(detail, 128, "receipt says at least %lld", (long long)min->integer);
    else
        snprintf(detail, 128, "receipt says unknown, because %s",
                 on_linux ? "nobody asked" : "the log was not readable");
    if (!on_linux)
        return exact->type == ST_NULL && (min->type == ST_NULL || min->integer <= truth);
    if (!asked)
        return exact->type == ST_NULL && min->type == ST_NULL;
    return exact->type == ST_INT && min->type == ST_INT && exact->integer == truth &&
           min->integer == truth;
}

static void check_burst(check *c, bool count, const char *n, const char *kind) {
    /* Inside a Linux sandbox the first path does not exist, so it is not refused. */
    char *target =
        on_linux ? st_strdup("/usr/.stanch-selfcheck") : st_asprintf("%s/outside", c->root);
    char *what = st_asprintf("%s refusals (%s)%s", n, kind, count ? ", counted" : "");
    char detail[128];
    st_buf out = {0}, bytes = {0};
    st_receipt r = {0};
    st_err err = {{0}};
    bool ok = inside(c, count, burst_script, (const char *const[3]){n, kind, target}, &out);
    if (!ok) {
        snprintf(detail, sizeof detail, "the command was not refused as expected");
    } else if (!load_receipt(c, &bytes, &r, &err)) {
        ok = false;
        snprintf(detail, sizeof detail, "%.100s", err.msg);
    } else {
        long truth = strtol(out.p, NULL, 10);
        ok = count_is_right(st_json_get(r.doc, "refusal_count"),
                            st_json_get(r.doc, "refusal_count_min"), count, truth, detail);
    }
    result(c, ok, what, detail);
    st_receipt_free(&r);
    st_buf_free(&bytes);
    st_buf_free(&out);
    free(what);
    free(target);
}

static void check_receipt(check *c) {
    st_buf bytes = {0};
    st_receipt r = {0};
    st_err err = {{0}};
    bool ok = load_receipt(c, &bytes, &r, &err);
    result(c, ok, "receipt is valid", err.msg);
    if (ok) {
        st_receipt_free(&r);
        size_t accepted = 0;
        for (size_t i = 0; i < bytes.len; i++) {
            bytes.p[i] ^= 1;
            if (st_receipt_verify(bytes.p, bytes.len, &r, &err)) {
                accepted++;
                st_receipt_free(&r);
            }
            bytes.p[i] ^= 1;
        }
        result(c, accepted == 0, "every altered receipt is rejected", "");
    }
    st_buf_free(&bytes);
}

/* Linux cannot refuse a protected name deep in the workspace while the command
 * runs. Such a file must be renamed afterwards, and the run must get no receipt. */
static void check_planted(check *c) {
    static const char script[] = "mkdir -p deep/.vscode && echo x >deep/.vscode/tasks.json";
    const char *argv[] = {c->self, "run", "--", "/bin/sh", "-c", script, NULL};
    char *receipt = st_asprintf("%s/" ST_RECEIPT_FILE, c->ws);
    char *planted = st_asprintf("%s/deep/.vscode", c->ws);
    char *renamed = st_asprintf("%s/deep/.vscode.stanch-blocked/tasks.json", c->ws);
    st_buf before = {0}, after = {0}, out = {0};
    struct stat sb;
    bool had = st_read_file(receipt, ST_RECEIPT_MAX, &before, NULL) == ST_READ_OK;
    int code = run(c, argv, &out);
    bool same = had && st_read_file(receipt, ST_RECEIPT_MAX, &after, NULL) == ST_READ_OK &&
                before.len == after.len && memcmp(before.p, after.p, before.len) == 0;
    bool ok =
        code == ST_EXIT_INTERNAL && same && lstat(planted, &sb) != 0 && lstat(renamed, &sb) == 0;
    if (!ok) {
        printf("      exit code %d\n", code);
        explain(c);
    }
    result(c, ok, "a planted settings file is renamed, and the run gets no receipt", "");
    st_buf_free(&before);
    st_buf_free(&after);
    st_buf_free(&out);
    free(receipt);
    free(planted);
    free(renamed);
}

static bool prepare(check *c, st_err *err) {
    const char *base = getenv("TMPDIR");
    char *made = st_asprintf("%s/stanch-check-XXXXXX", base && base[0] == '/' ? base : "/tmp");
    st_buf out = {0};
    bool ok = mkdtemp(made) != NULL && (c->root = realpath(made, NULL)) != NULL;
    free(made);
    if (ok) {
        c->home = st_asprintf("%s/home", c->root);
        c->ws = st_asprintf("%s/workspace", c->root);
        char *env_file = st_asprintf("%s/.env", c->ws);
        ok = mkdir(c->home, 0700) == 0 && mkdir(c->ws, 0700) == 0;
        int fd = ok ? open(env_file, O_WRONLY | O_CREAT | O_CLOEXEC, 0600) : -1;
        ok = fd >= 0 && write(fd, "SECRET=1\n", 9) == 9;
        if (fd >= 0)
            close(fd);
        free(env_file);
        ok = ok && run(c, (const char *const[]){"git", "init", "-q", NULL}, &out) == 0;
        st_buf_free(&out);
    }
    if (!ok)
        st_err_set(err, "cannot prepare a test workspace");
    return ok;
}

int st_cmd_selfcheck(const char *self) {
    st_err err = {{0}};
    if (!st_sandbox_probe(&err)) {
        fprintf(stderr, "stanch: refused: %s\n", err.msg);
        return ST_EXIT_REFUSED;
    }
    check c = {.self = strchr(self, '/') ? realpath(self, NULL) : st_strdup(self)};
    if (!c.self || !prepare(&c, &err)) {
        fprintf(stderr, "stanch: %s\n", err.msg[0] ? err.msg : "cannot find the stanch executable");
        c.failed = 1;
    } else {
        st_buf out = {0};
        if (!on_linux)
            printf("This takes about a minute.\n");
        result(&c, inside(&c, false, write_script, (const char *const[3]){0}, &out),
               "the workspace can be written", "");
        st_buf_free(&out);
        result(&c, inside(&c, false, env_script, (const char *const[3]){0}, &out),
               "reading .env is refused", "");
        st_buf_free(&out);
        check_receipt(&c);
        if (on_linux) {
            result(&c, inside(&c, false, tracer_script, (const char *const[3]){0}, &out),
                   "nothing traces the command by default", "");
            st_buf_free(&out);
            check_burst(&c, false, "0", "none");
            check_burst(&c, false, "1500", "same");
        }
        static const char *const bursts[][2] = {{"0", "none"},         {"1", "one"},
                                                {"1500", "same"},      {"5000", "same"},
                                                {"1500", "different"}, {"5000", "different"}};
        for (size_t i = 0; i < sizeof bursts / sizeof *bursts; i++)
            check_burst(&c, on_linux, bursts[i][0], bursts[i][1]);
        if (on_linux)
            check_planted(&c);
        printf(c.failed ? "selfcheck: %d checks FAILED\n" : "selfcheck: passed\n", c.failed);
    }
    if (c.root)
        nftw(c.root, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
    free(c.root);
    free(c.home);
    free(c.ws);
    free(c.self);
    return c.failed ? 1 : 0;
}
