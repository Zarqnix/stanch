/* SPDX-License-Identifier: Apache-2.0 */
#include "leash.h"
#include "supervise.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

/* How much of the time limit the system log may use. The rest is for the receipt. */
#define LOG_MS 3000
#define MAX_TRACKED 16

static int leash = -1, null_fd = -1;
static unsigned limit;
static volatile sig_atomic_t broken, asked;
static volatile pid_t tracked[MAX_TRACKED], worker;
static volatile sig_atomic_t is_command[MAX_TRACKED];

/* Everything below, up to on_time_up(), may run in a signal handler. */

static void kill_tracked(bool commands_only) {
    for (int i = 0; i < MAX_TRACKED; i++) {
        const pid_t pid = tracked[i];
        if (pid > 0 && (is_command[i] || !commands_only) && kill(-pid, SIGKILL) != 0)
            kill(pid, SIGKILL);
    }
}

static void look(void) {
    char b;
    if (broken || leash < 0 || read(leash, &b, 1) != 0)
        return; /* the first process never sends anything, so only its end can be read */
    broken = 1;
    alarm(limit);
    kill_tracked(true);
    /* The client may be waiting for these to close. */
    for (int fd = 0; fd < 3; fd++)
        dup2(null_fd, fd);
}

static void on_leash(int sig) {
    (void)sig;
    const int saved = errno;
    look();
    errno = saved;
}

static void on_time_up(int sig) {
    (void)sig;
    kill_tracked(false);
    kill(0, SIGKILL); /* what is left in this session's group, and this process */
    _exit(ST_EXIT_INTERNAL);
}

static void on_request(int sig) {
    (void)sig;
    asked = 1;
}

static void pass_on(int sig) {
    const int saved = errno;
    kill(worker, sig);
    errno = saved;
}

/* A handler during which none of the others can run. */
static bool handle(int sig, void (*handler)(int)) {
    struct sigaction sa = {.sa_handler = handler, .sa_flags = SA_RESTART};
    sigfillset(&sa.sa_mask);
    return sigaction(sig, &sa, NULL) == 0;
}

static bool handle_requests(void (*handler)(int)) {
    static const int requests[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
    bool ok = true;
    for (size_t i = 0; i < sizeof requests / sizeof *requests; i++)
        ok = handle(requests[i], handler) && ok;
    return ok;
}

/* The first process: nothing here may take time or fail. */
static _Noreturn void wait_for_worker(const sigset_t *old) {
    handle_requests(pass_on);
    sigprocmask(SIG_SETMASK, old, NULL);
    int ws = 0;
    pid_t r;
    while ((r = waitpid(worker, &ws, 0)) < 0 && errno == EINTR)
        ;
    _exit(r < 0 ? ST_EXIT_INTERNAL : st_exit_code(ws));
}

bool st_leash_start(unsigned limit_s, st_err *err) {
    int pair[2];
    sigset_t all, old;
    null_fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null_fd < 0 || socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
        st_err_set(err, "cannot prepare a second process: %s", strerror(errno));
        return false;
    }
    /* No signal may arrive before each process has its handlers. */
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &old);
    const pid_t pid = fork();
    if (pid > 0) {
        close(pair[1]);
        worker = pid;
        wait_for_worker(&old);
    }
    bool ok = pid == 0;
    if (ok) {
        close(pair[0]);
        leash = pair[1];
        limit = limit_s;
        /* A session of its own, so that killing the client's group does not reach it. */
        ok = setsid() >= 0 && handle(SIGIO, on_leash) && handle(SIGALRM, on_time_up) &&
             /* The supervisor takes these over while the command runs, and then gives
              * them back. Their default would end this process before the receipt. */
             handle_requests(on_request) &&
             /* The client may close our output before the receipt is written. */
             signal(SIGPIPE, SIG_IGN) != SIG_ERR && fcntl(leash, F_SETFD, FD_CLOEXEC) == 0 &&
             fcntl(leash, F_SETOWN, getpid()) == 0 &&
             fcntl(leash, F_SETFL, O_NONBLOCK | O_ASYNC) == 0;
    }
    if (!ok)
        st_err_set(err, "cannot start a second process: %s", strerror(errno));
    sigprocmask(SIG_SETMASK, &old, NULL);
    st_leash_check(); /* the first process may be gone already */
    return ok;
}

bool st_leash_broken(void) {
    return broken != 0;
}

bool st_leash_stopping(void) {
    return asked || broken;
}

int64_t st_leash_deadline(int64_t deadline) {
    static int64_t end;
    if (!broken)
        return deadline;
    if (!end)
        end = st_now_ms() + LOG_MS;
    return deadline < end ? deadline : end;
}

int st_leash_fd(void) {
    return broken ? -1 : leash;
}

void st_leash_check(void) {
    sigset_t all, old;
    if (leash < 0)
        return;
    sigfillset(&all);
    sigprocmask(SIG_BLOCK, &all, &old);
    look();
    sigprocmask(SIG_SETMASK, &old, NULL);
}

void st_leash_track(pid_t pid, bool command) {
    if (leash < 0 || pid <= 0)
        return;
    int i = 0;
    while (i < MAX_TRACKED - 1 && tracked[i] != 0)
        i++;
    is_command[i] = command;
    tracked[i] = pid;
    if (broken && command) /* it began too late for look() to see it */
        kill_tracked(true);
}

void st_leash_untrack(pid_t pid) {
    for (int i = 0; i < MAX_TRACKED; i++)
        if (pid > 0 && tracked[i] == pid)
            tracked[i] = 0;
}
