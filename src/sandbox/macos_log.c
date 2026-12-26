/* SPDX-License-Identifier: Apache-2.0 */
#include "macos_log.h"
#include "src/leash.h"
#include "src/supervise.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define LOG "/usr/bin/log"
#define READY_MS 5000
#define SAVED_MS 6000  /* how long to wait for late events */
#define QUERY_MS 15000 /* how long one query may take */

struct st_live_log {
    pid_t pid;
    int fd;
    bool ready;
    st_refusal_filter filter;
    st_refusal_tally tally;
    st_refusal_reader reader;
};

/* Starts `log` in its own group, so that Ctrl-C does not reach it. */
static pid_t spawn_log(const char *const *args, int *fd) {
    int p[2];
    if (pipe(p) != 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        st_supervise_child();
        int null = open("/dev/null", O_RDWR);
        if (null < 0 || dup2(null, 0) < 0 || dup2(p[1], 1) < 0 || dup2(null, 2) < 0)
            _exit(127);
        for (int i = 3; i < 256; i++)
            close(i);
        execv(LOG, (char *const *)(uintptr_t)args);
        _exit(127);
    }
    close(p[1]);
    if (pid < 0) {
        close(p[0]);
        return -1;
    }
    st_leash_track(pid, false);
    fcntl(p[0], F_SETFD, FD_CLOEXEC);
    *fd = p[0];
    return pid;
}

static void end_log(pid_t pid, int fd) {
    if (fd >= 0)
        close(fd);
    if (pid <= 0)
        return;
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR)
        ;
    st_leash_untrack(pid);
}

static char *predicate(const char *tag) {
    return st_asprintf("processID == 0 AND senderImagePath ENDSWITH \"/Sandbox\" AND "
                       "eventMessage CONTAINS \"%s\"",
                       tag);
}

void st_live_log_read(st_live_log *l) {
    char b[65536];
    if (l->fd < 0)
        return;
    ssize_t r = read(l->fd, b, sizeof b);
    if (r > 0) {
        l->ready = true; /* `log` prints a heading once it is listening */
        st_refusal_feed(&l->reader, &l->tally, &l->filter, b, (size_t)r);
    } else if (r == 0 || errno != EINTR) {
        close(l->fd);
        l->fd = -1;
    }
}

st_live_log *st_live_log_start(const st_refusal_filter *f) {
    st_live_log *l = st_calloc(1, sizeof *l);
    l->fd = -1;
    l->filter = *f;
    char *pred = predicate(f->tag);
    const char *const args[] = {LOG, "stream", "--style", "ndjson", "--predicate", pred, NULL};
    l->pid = spawn_log(args, &l->fd);
    free(pred);
    int64_t deadline = st_now_ms() + READY_MS;
    while (l->fd >= 0 && !l->ready && st_now_ms() < st_leash_deadline(deadline)) {
        struct pollfd p = {.fd = l->fd, .events = POLLIN};
        if (poll(&p, 1, 100) > 0)
            st_live_log_read(l);
    }
    return l;
}

void st_live_log_filter(st_live_log *l, const st_refusal_filter *f) {
    l->filter = *f;
}

int st_live_log_fd(const st_live_log *l) {
    return l->fd;
}

bool st_live_log_complete(const st_live_log *l) {
    return l->fd < 0 || st_refusal_markers(&l->tally) == ST_MARKERS;
}

st_refusal_tally st_live_log_stop(st_live_log *l) {
    st_refusal_tally t = l->tally;
    end_log(l->pid, l->fd);
    st_refusal_reader_free(&l->reader);
    free(l);
    return t;
}

void st_saved_log_read(const st_refusal_filter *f, time_t began, st_refusal_tally *out) {
    char start[64];
    struct tm tm;
    time_t from = began - 1;
    if (!localtime_r(&from, &tm) || strftime(start, sizeof start, "%Y-%m-%d %H:%M:%S%z", &tm) == 0)
        return;
    char *pred = predicate(f->tag);
    const char *const args[] = {LOG,       "show", "--style",     "ndjson", "--info",
                                "--start", start,  "--predicate", pred,     NULL};
    int64_t give_up = st_now_ms() + SAVED_MS;
    for (;;) {
        st_refusal_tally t = {0};
        st_refusal_reader reader = {0};
        int fd = -1;
        pid_t pid = spawn_log(args, &fd);
        int64_t deadline = st_now_ms() + QUERY_MS, left;
        size_t total = 0;
        while (fd >= 0 && (left = st_leash_deadline(deadline) - st_now_ms()) > 0) {
            struct pollfd p = {.fd = fd, .events = POLLIN};
            char b[65536];
            if (poll(&p, 1, (int)left) <= 0)
                continue;
            ssize_t r = read(fd, b, sizeof b);
            if (r < 0 && errno == EINTR)
                continue;
            if (r <= 0)
                break;
            total += (size_t)r;
            st_refusal_feed(&reader, &t, f, b, (size_t)r);
        }
        end_log(pid, fd);
        st_refusal_reader_free(&reader);
        /* Each reading is a true minimum, so the highest is as well. */
        if (st_refusal_markers(&t) >= st_refusal_markers(out) && t.count >= out->count)
            *out = t;
        /* No output at all means that this account may not read the log. */
        if (total == 0 || st_refusal_markers(&t) == ST_MARKERS ||
            st_now_ms() > st_leash_deadline(give_up))
            break;
        usleep(500000);
    }
    free(pred);
}
