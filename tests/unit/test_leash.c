/* SPDX-License-Identifier: Apache-2.0 */
#include "src/leash.h"
#include "src/supervise.h"
#include "test.h"

#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

/* True if everything that held the other end of this pipe is gone by then. */
static bool ends_within(int fd, int ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    char c;
    return poll(&p, 1, ms) == 1 && read(fd, &c, 1) == 0;
}

/* A child in a group of its own that sleeps, holding only pipe `keep`. */
static pid_t sleeper(int pipes[3][2], int keep) {
    pid_t pid = fork();
    if (pid == 0) {
        st_supervise_child();
        for (int i = 0; i < 3; i++)
            for (int k = 0; k < 2; k++)
                if (i != keep || k == 0)
                    close(pipes[i][k]);
        sleep(60);
        _exit(0);
    }
    return pid;
}

/* A second process that is stuck for good must still end, with all it started. */
static void test_limit(void) {
    enum { COMMAND, HELPER, WORKER };
    int pipes[3][2], ready[2];
    CHECK(pipe(pipes[0]) == 0 && pipe(pipes[1]) == 0 && pipe(pipes[2]) == 0 && pipe(ready) == 0);
    const pid_t first = fork();
    if (first == 0) {
        st_err err;
        if (!st_leash_start(1, &err))
            _exit(9);
        st_leash_track(sleeper(pipes, COMMAND), true);
        st_leash_track(sleeper(pipes, HELPER), false);
        close(pipes[COMMAND][1]);
        close(pipes[HELPER][1]);
        if (st_leash_broken() || st_leash_deadline(7) != 7 || write(ready[1], "r", 1) != 1)
            _exit(9);
        for (;;)
            pause();
    }
    for (int i = 0; i < 3; i++)
        close(pipes[i][1]);
    char c = 0;
    CHECK(read(ready[0], &c, 1) == 1 && c == 'r');
    CHECK(!ends_within(pipes[COMMAND][0], 200));
    CHECK(kill(first, SIGKILL) == 0 && waitpid(first, NULL, 0) == first);
    CHECK(ends_within(pipes[COMMAND][0], 500)); /* at once */
    CHECK(!ends_within(pipes[HELPER][0], 200)); /* the others have until the limit */
    CHECK(ends_within(pipes[HELPER][0], 3000));
    CHECK(ends_within(pipes[WORKER][0], 3000));
    for (int i = 0; i < 3; i++)
        close(pipes[i][0]);
    close(ready[0]);
    close(ready[1]);
}

/* While the first process lives, it passes on signals and the exit code. */
static void test_ordinary(void) {
    int ready[2], ws = 0;
    CHECK(pipe(ready) == 0);
    const pid_t first = fork();
    if (first == 0) {
        st_err err;
        if (!st_leash_start(1, &err) || st_leash_stopping() || write(ready[1], "r", 1) != 1)
            _exit(9);
        for (int i = 0; i < 500 && !st_leash_stopping(); i++)
            usleep(10000);
        usleep(200000); /* writing the receipt: more signals arrive, and change nothing */
        _exit(st_leash_stopping() && !st_leash_broken() ? 42 : 9);
    }
    char c = 0;
    CHECK(read(ready[0], &c, 1) == 1);
    static const int signals[] = {SIGINT, SIGTERM, SIGTERM, SIGHUP, SIGQUIT};
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++) {
        CHECK(kill(first, signals[i]) == 0);
        usleep(20000);
    }
    CHECK(waitpid(first, &ws, 0) == first);
    CHECK(st_exit_code(ws) == 42);
    close(ready[0]);
    close(ready[1]);
}

void test_leash(void) {
    /* Without a first process, nothing changes. */
    CHECK(!st_leash_broken() && st_leash_fd() == -1 && st_leash_deadline(5) == 5);
    test_limit();
    test_ordinary();
}
