/* SPDX-License-Identifier: Apache-2.0 */
/* The layers of the Linux sandbox that need no special permission. The rest is
 * tested by tests/integration/test_linux.sh. */
#include "test.h"

#ifdef __linux__
#include "src/sandbox/linux.h"
#include "src/supervise.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void test_plan(void) {
    st_plan p = {.count = true}, q;
    st_strv_add(&p.read, "/usr");
    st_strv_add(&p.read, "/a\nb \xff");
    st_strv_add(&p.links, "/bin");
    st_strv_add(&p.links, "usr/bin");
    st_strv_add(&p.env, "EMPTY=");
    st_strv_add(&p.command, "true");
    st_strv_add(&p.command, "");
    for (int i = 0; i < 4; i++)
        st_strv_add(&p.settings, "/x");
    st_buf b = {0};
    st_plan_write(&p, &b);
    CHECK(st_plan_read(b.p, b.len, &q));
    CHECK(q.count && !q.no_network && q.read.n == 2 && q.write.n == 0 && q.command.n == 2);
    CHECK(strcmp(q.read.v[1], "/a\nb \xff") == 0 && q.command.v[1][0] == '\0');
    st_plan_free(&q);
    for (size_t n = 0; n < b.len; n++) /* a part of a plan is no plan */
        CHECK(!st_plan_read(b.p, n, &q));
    st_buf_add(&b, "x", 2);
    CHECK(!st_plan_read(b.p, b.len, &q));
    st_buf_free(&b);
    CHECK(!st_plan_read("0\0000\0-1\0", 7, &q));
    static const char odd[] = "0\0000\00\00\00\00\00\00\0001\0t\04\0a\0b\0c\0d";
    CHECK(!st_plan_read(odd, sizeof odd, &q)); /* "01" is not how a count is written */
    st_plan_free(&p);
}

/* Runs a function in a child, which reports the number of its first failed line. */
static int in_child(int (*f)(void)) {
    pid_t pid = fork();
    if (pid == 0)
        _exit(f());
    int ws = -1;
    while (waitpid(pid, &ws, 0) < 0 && errno == EINTR)
        ;
    return st_exit_code(ws);
}
#define MUST(cond)                                                                                 \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            fprintf(stderr, "%s:%d: in a child: %s (errno %d)\n", __FILE__, __LINE__, #cond,       \
                    errno);                                                                        \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

static int blocked(void) {
    st_step step;
    MUST(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    MUST(st_seccomp_block(ST_BLOCK_QUIETLY, &step) == 0);
    MUST(unshare(CLONE_NEWUSER) != 0 && errno == EPERM);
    MUST(unshare(CLONE_FILES) == 0); /* harmless */
    MUST(syscall(SYS_clone, CLONE_NEWUSER | SIGCHLD, NULL, NULL, NULL, 0) < 0 && errno == EPERM);
    MUST(syscall(435, NULL, 0) < 0 && errno == ENOSYS); /* clone3 */
    MUST(syscall(425, 1, NULL) < 0 && errno == EPERM);  /* io_uring_setup */
    MUST(mount("a", "/", "tmpfs", 0, NULL) != 0 && errno == EPERM);
    MUST(syscall(SYS_keyctl, 0, 0, 0, 0, 0) < 0 && errno == EPERM);
    MUST(socket(AF_VSOCK, SOCK_STREAM, 0) < 0 && errno == EPERM);
    MUST(socket(AF_ALG, SOCK_SEQPACKET, 0) < 0 && errno == EPERM);
    static const int usual[] = {AF_UNIX, AF_INET, AF_INET6};
    for (size_t i = 0; i < sizeof usual / sizeof *usual; i++) {
        int fd = socket(usual[i], SOCK_STREAM, 0);
        MUST(fd >= 0 || errno == EAFNOSUPPORT);
        close(fd);
    }
    char c = 'x';
    MUST(ioctl(0, TIOCSTI, &c) != 0 && errno == EPERM);
    int n;
    MUST(ioctl(0, FIONREAD, &n) == 0 || errno != EPERM);
    pid_t pid = fork(); /* ordinary processes still work */
    if (pid == 0)
        _exit(7);
    int ws;
    MUST(waitpid(pid, &ws, 0) == pid && WEXITSTATUS(ws) == 7);
    return 0;
}

static int blocked_for_git(void) {
    st_step step;
    MUST(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    MUST(st_seccomp_block(ST_BLOCK_GIT, &step) == 0);
    MUST(socket(AF_UNIX, SOCK_STREAM, 0) < 0 && errno == EPERM);
    MUST(socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM);
    return 0;
}

static char dir[] = "/tmp/stanch-unit-XXXXXX";

static int landlocked(void) {
    st_step step;
    char inside[64], outside[64];
    snprintf(inside, sizeof inside, "%s/w/new", dir);
    snprintf(outside, sizeof outside, "%s/new", dir);
    char *w = st_asprintf("%s/w", dir);
    MUST(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
    MUST(st_landlock_git((const char *const[]){w, "/does/not/exist", NULL}, &step));
    free(w);
    MUST(open(inside, O_WRONLY | O_CREAT, 0600) >= 0);
    MUST(open(outside, O_WRONLY | O_CREAT, 0600) < 0 && errno == EACCES);
    MUST(open("/etc/passwd", O_RDONLY) >= 0);
    MUST(open("/dev/null", O_WRONLY) >= 0);
    return 0;
}

/* What the command of a real run does, but with the counter as an ordinary
 * process. Returns 0 if the count is exact. */
static int counted(void) {
    st_step step;
    int sock[2];
    MUST(socketpair(AF_UNIX, SOCK_STREAM, 0, sock) == 0);
    char target[64];
    snprintf(target, sizeof target, "%s/new", dir);
    pid_t pid = fork();
    if (pid == 0) {
        char c;
        MUST(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
        MUST(st_landlock_git((const char *const[]){NULL}, &step));
        int listener = st_seccomp_block(ST_BLOCK_COUNTED, &step);
        MUST(listener >= 0 && write(sock[1], &listener, sizeof listener) == sizeof listener);
        MUST(read(sock[1], &c, 1) == 1);
        MUST(unshare(CLONE_NEWUSER) != 0); /* stands for the last check: not counted */
        MUST(st_seccomp_trace(&step));
        for (int i = 0; i < 40; i++)
            MUST(open(target, O_WRONLY | O_CREAT, 0600) < 0);
        for (int i = 0; i < 9; i++)
            MUST(syscall(425, 1, NULL) < 0 && errno == EPERM);
        pid_t child = fork();
        if (child == 0) {
            MUST(mkdir(target, 0700) != 0 && open("/nonexistent/x", O_RDONLY) < 0);
            return 0;
        }
        MUST(waitpid(child, NULL, 0) == child);
        return 33;
    }
    /* The listener has the same number here only if it is fetched from the child. */
    int theirs = -1;
    MUST(read(sock[0], &theirs, sizeof theirs) == sizeof theirs);
    int pidfd = (int)syscall(434, pid, 0);              /* pidfd_open */
    int listener = (int)syscall(438, pidfd, theirs, 0); /* pidfd_getfd */
    MUST(listener >= 0 && st_init_trace(pid) && write(sock[0], "", 1) == 1);
    int64_t refused = -1;
    int code = st_init_wait(pid, listener, false, &refused);
    MUST(code == 33);
    MUST(refused == 50);
    return 0;
}

void test_linux(void) {
    test_plan();
    if (st_landlock_abi() < ST_LANDLOCK_MIN) {
        puts("skip test_linux: this kernel has no suitable Landlock");
        return;
    }
    CHECK(mkdtemp(dir) != NULL);
    char *w = st_asprintf("%s/w", dir), *made = st_asprintf("%s/w/new", dir);
    CHECK(mkdir(w, 0700) == 0);
    CHECK(in_child(blocked) == 0);
    CHECK(in_child(blocked_for_git) == 0);
    CHECK(in_child(landlocked) == 0);
    CHECK(in_child(counted) == 0);
    unlink(made);
    rmdir(w);
    CHECK(rmdir(dir) == 0); /* nothing else was created */
    free(w);
    free(made);
}
#else
void test_linux(void) {
}
#endif
