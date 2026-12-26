/* SPDX-License-Identifier: Apache-2.0 */
#include "supervise.h"
#include "leash.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* After SIGTERM or SIGHUP the child has this long to finish. */
#define GRACE_MS 10000
/* Ctrl-C is the child's business until it has been pressed this many times. */
#define MAX_INTERRUPTS 3
#define MAX_FDS 4

struct st_supervisor {
    pid_t child;
    int status;
    bool ended;
    bool stopping;
    int interrupts;
    int64_t kill_at; /* 0: no deadline */
    int tty;         /* -1: Stanch is not in charge of a terminal */
    pid_t our_group;
    struct termios modes;
};

static const int handled[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGCHLD, SIGCONT};
#define N_HANDLED (sizeof handled / sizeof *handled)
static struct sigaction previous[N_HANDLED], previous_ttou;
static int wake[2] = {-1, -1};

/* Handlers only pass the signal number on, because little else is safe there. */
static void on_signal(int sig) {
    int saved = errno;
    unsigned char b = (unsigned char)sig;
    ssize_t w = write(wake[1], &b, 1);
    (void)w; /* a full pipe already guarantees a wake-up */
    errno = saved;
}

int64_t st_now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

int st_exit_code(int ws) {
    return WIFSIGNALED(ws) ? 128 + WTERMSIG(ws) : WEXITSTATUS(ws);
}

st_supervisor *st_supervise_begin(st_err *err) {
    if (pipe(wake) != 0) {
        st_err_set(err, "cannot create a pipe: %s", strerror(errno));
        return NULL;
    }
    for (int i = 0; i < 2; i++) {
        fcntl(wake[i], F_SETFD, FD_CLOEXEC);
        fcntl(wake[i], F_SETFL, O_NONBLOCK);
    }
    st_supervisor *s = st_calloc(1, sizeof *s);
    s->our_group = getpgrp();
    s->tty = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    /* A background job must not take the terminal. */
    if (s->tty >= 0 && (tcgetpgrp(s->tty) != s->our_group || tcgetattr(s->tty, &s->modes) != 0)) {
        close(s->tty);
        s->tty = -1;
    }
    struct sigaction sa = {.sa_handler = on_signal, .sa_flags = SA_RESTART};
    sigemptyset(&sa.sa_mask);
    for (size_t i = 0; i < N_HANDLED; i++)
        sigaction(handled[i], &sa, &previous[i]);
    /* Without this, taking the terminal back would stop Stanch itself. */
    struct sigaction ignore = {.sa_handler = SIG_IGN};
    sigemptyset(&ignore.sa_mask);
    sigaction(SIGTTOU, &ignore, &previous_ttou);
    return s;
}

void st_supervise_child(void) {
    setpgid(0, 0);
    struct sigaction sa = {.sa_handler = SIG_DFL};
    sigemptyset(&sa.sa_mask);
    for (int sig = 1; sig < 32; sig++)
        if (sig != SIGKILL && sig != SIGSTOP)
            sigaction(sig, &sa, NULL);
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
}

void st_supervise_adopt(st_supervisor *s, pid_t child) {
    s->child = child;
    st_leash_track(child, true);
    /* The child does the same. Whichever runs first wins, and both agree. */
    setpgid(child, child);
    if (s->tty >= 0)
        tcsetpgrp(s->tty, child);
}

static void kill_group(const st_supervisor *s, int sig) {
    if (kill(-s->child, sig) != 0)
        kill(s->child, sig);
}

/* The user pressed Ctrl-Z: stop as well, so that the shell regains control. */
static void follow_stop(st_supervisor *s) {
    if (s->tty < 0)
        return;
    struct termios child_modes;
    bool saved = tcgetattr(s->tty, &child_modes) == 0;
    tcsetattr(s->tty, TCSADRAIN, &s->modes);
    tcsetpgrp(s->tty, s->our_group);
    raise(SIGSTOP);
    /* Continued. In the background, the child runs without the terminal. */
    if (tcgetpgrp(s->tty) == s->our_group) {
        if (saved)
            tcsetattr(s->tty, TCSADRAIN, &child_modes);
        tcsetpgrp(s->tty, s->child);
    }
    kill_group(s, SIGCONT);
}

/* Gives the terminal back as it was. Safe to repeat. */
static void release_terminal(st_supervisor *s) {
    if (s->tty < 0)
        return;
    tcsetpgrp(s->tty, s->our_group);
    tcsetattr(s->tty, TCSADRAIN, &s->modes);
    close(s->tty);
    s->tty = -1;
}

static void finish(st_supervisor *s, int status) {
    s->status = status;
    s->ended = true;
    st_leash_untrack(s->child);
    release_terminal(s);
}

static void reap(st_supervisor *s) {
    int ws;
    pid_t w;
    while (!s->ended && (w = waitpid(s->child, &ws, WNOHANG | WUNTRACED)) != 0) {
        if (w < 0) {
            if (errno == EINTR)
                continue;
            finish(s, ST_EXIT_INTERNAL); /* cannot happen: the child is ours */
        } else if (WIFSTOPPED(ws)) {
            follow_stop(s);
        } else {
            finish(s, st_exit_code(ws));
        }
    }
}

static void handle(st_supervisor *s, int sig) {
    if (s->ended || sig == SIGCHLD)
        return; /* reap() runs after every wake-up */
    if (s->child <= 0) {
        s->stopping = s->stopping || sig != SIGCONT;
        return;
    }
    switch (sig) {
    case SIGCONT:
        kill_group(s, SIGCONT);
        break;
    case SIGINT:
    case SIGQUIT:
        kill_group(s, ++s->interrupts >= MAX_INTERRUPTS ? SIGKILL : sig);
        break;
    default:
        s->stopping = true;
        kill_group(s, sig);
        if (!s->kill_at)
            s->kill_at = st_now_ms() + GRACE_MS;
        break;
    }
}

bool st_supervise_step(st_supervisor *s, const int *fds, int n_fds, st_readable cb, void *ctx,
                       int timeout_ms) {
    struct pollfd p[MAX_FDS + 2] = {{.fd = wake[0], .events = POLLIN}};
    if (n_fds > MAX_FDS)
        n_fds = MAX_FDS;
    for (int i = 0; i < n_fds; i++)
        p[i + 1] = (struct pollfd){.fd = fds[i], .events = POLLIN};
    p[n_fds + 1] = (struct pollfd){.fd = st_leash_fd(), .events = POLLIN};
    if (s->kill_at && !s->ended) {
        int64_t left = s->kill_at - st_now_ms();
        if (left <= 0) {
            kill_group(s, SIGKILL);
            left = 100;
        }
        if (timeout_ms < 0 || left < timeout_ms)
            timeout_ms = (int)left;
    }
    if (poll(p, (nfds_t)n_fds + 2, timeout_ms) > 0) {
        if (p[n_fds + 1].revents)
            st_leash_check();
        unsigned char sigs[64];
        ssize_t r;
        while (p[0].revents && (r = read(wake[0], sigs, sizeof sigs)) > 0)
            for (ssize_t i = 0; i < r; i++)
                handle(s, sigs[i]);
        for (int i = 0; i < n_fds; i++)
            if (p[i + 1].revents)
                cb(ctx, i);
    }
    if (s->child > 0)
        reap(s);
    return s->ended;
}

int st_supervise_status(const st_supervisor *s) {
    return s->status;
}

bool st_supervise_has_terminal(const st_supervisor *s) {
    return s->tty >= 0;
}

bool st_supervise_stopping(const st_supervisor *s) {
    return s->stopping || st_leash_stopping();
}

void st_supervise_end(st_supervisor *s) {
    release_terminal(s);
    for (size_t i = 0; i < N_HANDLED; i++)
        sigaction(handled[i], &previous[i], NULL);
    sigaction(SIGTTOU, &previous_ttou, NULL);
    for (int i = 0; i < 2; i++) {
        close(wake[i]);
        wake[i] = -1;
    }
    free(s);
}
