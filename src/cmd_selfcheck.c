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

/* write <path>              exit 0 if the file could be written
 * refused <path>            exit 0 if reading it was refused by the system
 * burst <n> <same|other> <path>  attempts n forbidden writes; prints how many
 *                           really were refused */
int st_probe(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[0], "write") == 0) {
        int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        bool ok = fd >= 0 && write(fd, "ok\n", 3) == 3;
        if (fd >= 0)
            close(fd);
        return ok ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[0], "refused") == 0) {
        int fd = open(argv[1], O_RDONLY | O_CLOEXEC);
        if (fd >= 0)
            close(fd);
        return fd < 0 && (errno == EPERM || errno == EACCES) ? 0 : 1;
    }
    if (argc == 4 && strcmp(argv[0], "burst") == 0) {
        char *end;
        long n = strtol(argv[1], &end, 10), refused = 0;
        if (*end || n < 0 || n > 1000000)
            return ST_EXIT_USAGE;
        bool same = strcmp(argv[2], "same") == 0;
        for (long i = 0; i < n; i++) {
            char *path = st_asprintf("%s.%ld", argv[3], same ? 0 : i);
            int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            if (fd >= 0)
                close(fd);
            else if (errno == EPERM || errno == EACCES)
                refused++;
            free(path);
        }
        printf("%ld\n", refused);
        return refused == n ? 0 : 1;
    }
    return ST_EXIT_USAGE;
}

/* ---- Outside ---- */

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

static bool probe(check *c, const char *const *args, st_buf *out) {
    const char *argv[12] = {c->self, "run", "--", c->self, "__probe"};
    size_t n = 5;
    for (; *args && n < 11; args++)
        argv[n++] = *args;
    argv[n] = NULL;
    int code = run(c, argv, out);
    if (code != 0) {
        printf("      exit code %d\n", code);
        explain(c);
    }
    return code == 0;
}

/* The receipt may claim fewer refusals than there were, but never more. */
static void check_burst(check *c, const char *n, const char *kind) {
    char *target = st_asprintf("%s/outside", c->root);
    char *what = st_asprintf("%s refusals (%s)", n, kind);
    char detail[128];
    st_buf out = {0}, bytes = {0};
    st_receipt r = {0};
    st_err err = {{0}};
    bool ok = probe(c, (const char *const[]){"burst", n, kind, target, NULL}, &out);
    if (!ok) {
        snprintf(detail, sizeof detail, "the command was not refused as expected");
    } else if (!load_receipt(c, &bytes, &r, &err)) {
        ok = false;
        snprintf(detail, sizeof detail, "%.100s", err.msg);
    } else {
        long truth = strtol(out.p, NULL, 10);
        const st_json *exact = st_json_get(r.doc, "refusal_count");
        const st_json *min = st_json_get(r.doc, "refusal_count_min");
        if (exact->type == ST_INT) {
            ok = exact->integer == truth;
            snprintf(detail, sizeof detail, "receipt says %lld", (long long)exact->integer);
        } else if (min->type == ST_INT) {
            ok = min->integer <= truth;
            snprintf(detail, sizeof detail, "receipt says at least %lld", (long long)min->integer);
        } else {
            snprintf(detail, sizeof detail,
                     "receipt says unknown, because the log was not readable");
        }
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
        printf("This takes about a minute.\n");
        result(&c, probe(&c, (const char *const[]){"write", "file.txt", NULL}, &out),
               "the workspace can be written", "");
        st_buf_free(&out);
        result(&c, probe(&c, (const char *const[]){"refused", ".env", NULL}, &out),
               "reading .env is refused", "");
        st_buf_free(&out);
        check_receipt(&c);
        check_burst(&c, "0", "none");
        check_burst(&c, "1", "one");
        check_burst(&c, "1500", "same");
        check_burst(&c, "5000", "same");
        check_burst(&c, "1500", "different");
        check_burst(&c, "5000", "different");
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
