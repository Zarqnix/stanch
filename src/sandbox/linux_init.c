/* SPDX-License-Identifier: Apache-2.0 */
/* Process 1 of the sandbox. It never restricts anything: counting happens beside
 * the rules, so a mistake here can make a number wrong but cannot let anything out. */
#include "linux.h"
#include "src/supervise.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/ptrace.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>

long ptrace(int, ...); /* <sys/ptrace.h> clashes with <linux/ptrace.h> */

/* The last check before the command makes one blocked call. */
#define BLOCKED_BY_CHECK 1

static volatile sig_atomic_t command_pid;

/* Signals from outside go to the command's group. SIGUSR1 stands for "continue,
 * and take the terminal back". */
static void pass_on(int sig) {
    int saved = errno;
    const pid_t to = (pid_t)command_pid;
    if (to > 0) {
        if (sig == SIGUSR1) {
            int tty = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
            if (tty >= 0) {
                tcsetpgrp(tty, to);
                close(tty);
            }
            sig = SIGCONT;
        }
        if (kill(-to, sig) != 0)
            kill(to, sig);
    }
    errno = saved;
}

static const int passed[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGCONT, SIGUSR1};

/* A signal that arrived before process 1 knew the command would be lost: the
 * command can be running long before st_init_wait() starts. So the signals wait
 * from before the fork until the command is known. */
void st_init_hold(bool hold) {
    sigset_t set;
    sigemptyset(&set);
    for (size_t i = 0; i < sizeof passed / sizeof *passed; i++)
        sigaddset(&set, passed[i]);
    sigprocmask(hold ? SIG_BLOCK : SIG_UNBLOCK, &set, NULL);
}

void st_init_adopt(pid_t command) {
    command_pid = command;
    st_init_hold(false);
}

void st_init_begin(void) {
    struct sigaction sa = {.sa_handler = pass_on, .sa_flags = SA_RESTART};
    sigemptyset(&sa.sa_mask);
    for (size_t i = 0; i < sizeof passed / sizeof *passed; i++)
        sigaction(passed[i], &sa, NULL);
    struct sigaction ignore = {.sa_handler = SIG_IGN};
    sigemptyset(&ignore.sa_mask);
    sigaction(SIGTTOU, &ignore, NULL);
}

/* The command was stopped, for example with Ctrl-Z. Stopping the helper as well
 * tells Stanch, and through it the shell. The helper shares this process's group,
 * and process 1 does not stop itself. */
static void show_stop(void) {
    if (getpid() == 1)
        kill(0, SIGSTOP);
}

/* ---- Counting ---- */

typedef struct {
    int listener;
    _Atomic int64_t blocked;
    int64_t refused;
    bool no_network;
} counter;

/* Refuses and counts the calls that are always blocked. The kernel never runs
 * them, and if nobody answered they would fail as well. */
static void *answer(void *arg) {
    counter *c = arg;
    for (;;) {
        struct seccomp_notif q;
        memset(&q, 0, sizeof q); /* the kernel insists */
        if (ioctl(c->listener, SECCOMP_IOCTL_NOTIF_RECV, &q) != 0) {
            if (errno == EINTR || errno == ENOENT)
                continue;
            return NULL;
        }
        /* Count first, answer second. The caller goes on as soon as it has its
         * answer, and may be the last process: the total is read right after it
         * ends, and must already include this call. */
        struct seccomp_notif_resp a = {.id = q.id, .error = -EPERM};
        atomic_fetch_add(&c->blocked, 1);
        (void)ioctl(c->listener, SECCOMP_IOCTL_NOTIF_SEND, &a); /* fails if it was killed */
    }
}

static void add_result(counter *c, pid_t tid) {
    struct ptrace_syscall_info s;
    memset(&s, 0, sizeof s);
    if (ptrace(PTRACE_GET_SYSCALL_INFO, tid, sizeof s, &s) <= 0 ||
        s.op != PTRACE_SYSCALL_INFO_EXIT || !s.exit.is_error)
        return; /* it worked, or was killed meanwhile */
    const int64_t e = -(int64_t)s.exit.rval;
    /* Without a network, connecting fails because no route exists. */
    if (e == EACCES || e == EPERM || e == EROFS || (c->no_network && e == ENETUNREACH))
        c->refused++;
}

/* Handles one stop of a traced thread, and lets it go on. True if this was a real
 * stop, such as Ctrl-Z. */
static bool traced_stop(counter *c, pid_t tid, int ws) {
    int sig = WSTOPSIG(ws), how = PTRACE_CONT;
    const int event = ws >> 16;
    bool stopped = false;
    if (event == PTRACE_EVENT_SECCOMP) {
        how = PTRACE_SYSCALL; /* stop again once the result is known */
        sig = 0;
    } else if (sig == (SIGTRAP | 0x80)) {
        add_result(c, tid);
        sig = 0;
    } else if (event == PTRACE_EVENT_STOP) {
        stopped = sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU;
        if (stopped)
            how = PTRACE_LISTEN;
        sig = 0;
    } else if (event) {
        sig = 0;
    }
    ptrace(how, tid, 0, (long)sig); /* fails only if the thread was killed */
    return stopped;
}

bool st_init_trace(pid_t command) {
    return ptrace(PTRACE_SEIZE, command, 0,
                  (long)(PTRACE_O_TRACESECCOMP | PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
                         PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC |
                         PTRACE_O_EXITKILL)) == 0;
}

/* ---- Waiting ---- */

int st_init_wait(pid_t command, int listener, bool no_network, int64_t *refused) {
    counter c = {.listener = listener, .no_network = no_network};
    atomic_init(&c.blocked, -BLOCKED_BY_CHECK);
    const bool counting = listener >= 0;
    pthread_t thread;
    bool answering = counting && pthread_create(&thread, NULL, answer, &c) == 0;
    int code = ST_EXIT_INTERNAL;
    bool running = true;
    for (;;) {
        int ws;
        pid_t pid = waitpid(-1, &ws, __WALL | WUNTRACED);
        if (pid < 0) {
            if (errno == EINTR)
                continue;
            break; /* everything has ended */
        }
        if (WIFSTOPPED(ws)) {
            bool stopped = counting ? traced_stop(&c, pid, ws) : true;
            if (stopped && pid == command)
                show_stop();
            continue;
        }
        if (pid == command && running) {
            running = false;
            command_pid = 0;
            code = st_exit_code(ws);
            /* Whatever is left has no one to work for. Outside a sandbox this would
             * end every process of the user, so it is for process 1 alone. */
            if (getpid() == 1)
                kill(-1, SIGKILL);
        }
    }
    /* Nobody is left to make a blocked call, so the number is final. */
    *refused = answering ? c.refused + atomic_load(&c.blocked) : -1;
    return code;
}
