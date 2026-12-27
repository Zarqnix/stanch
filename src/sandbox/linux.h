/* SPDX-License-Identifier: Apache-2.0 */
/* Internal interfaces of the Linux backend (DESIGN.md section 6.2).
 *
 *   stanch run ── exec ──► helper ── fork ──► init ── fork ──► command
 *   outside                new namespaces     process 1        fully confined
 *
 * The helper is a fresh process, so it holds no key and none of the caller's
 * environment. When init ends, the kernel ends everything that is left. */
#ifndef STANCH_LINUX_H
#define STANCH_LINUX_H

#include "stanch/util.h"

#include <errno.h>
#include <sys/types.h>

struct sock_filter;

/* What the helper has to build. Paths are resolved, and appear inside where they
 * are outside. */
typedef struct {
    st_strv read;    /* read-only files and directories */
    st_strv write;   /* writable files and directories */
    st_strv links;   /* symbolic links: path, target, path, target... */
    st_strv shields; /* 's', 'r' or 'p' (see protect.h), then the path */
    st_strv hidden;  /* directories that look locked, even if they do not exist */
    st_strv env;     /* the command's environment */
    st_strv command;
    st_strv settings; /* private directory, working directory, home, token */
    bool no_network;
    bool count;
} st_plan;
#define ST_PLAN_ROOT 0
#define ST_PLAN_CWD 1
#define ST_PLAN_HOME 2
#define ST_PLAN_TOKEN 3

void st_plan_write(const st_plan *p, st_buf *out);
bool st_plan_read(const char *data, size_t n, st_plan *out);
void st_plan_free(st_plan *p);

/* Inside /tmp: what the last check before the command tries to touch. */
#define ST_CANARY_DIR "/tmp/.stanch-"
/* Settings that Stanch provides to the command. Read-only. */
#define ST_RUN_DIR "/run/stanch"

/* What was being done when something failed, and why it failed. */
typedef struct {
    const char *what;
    int code;
} st_step;
/* Records errno. Always returns false. */
static inline bool st_failed(st_step *step, const char *what) {
    step->what = what;
    step->code = errno;
    return false;
}

/* ---- Namespaces and mounts ---- */

/* New user namespace, keeping the same user and group, plus `others`. */
bool st_ns_enter(int others, st_step *step);
bool st_ns_loopback(st_step *step);
/* Builds the file system view and makes it the root. Call as process 1. */
bool st_ns_build_root(const st_plan *p, st_step *step);
/* Gives up every capability for good. */
bool st_ns_drop_privileges(st_step *step);
/* For Stanch's own Git commands: hides one directory and /run. */
bool st_ns_hide(const char *dir, st_step *step);

/* ---- Landlock ---- */

#define ST_LANDLOCK_MIN 3
/* The kernel's Landlock version, or -1 with errno set. */
long st_landlock_abi(void);
/* Restricts this process to the plan. Independent of the mounts. */
bool st_landlock_plan(const st_plan *p, st_step *step);
/* Reading anywhere, writing only beneath `write`. */
bool st_landlock_git(const char *const *write, st_step *step);

/* Reading beneath `read` only, and writing nowhere. */
bool st_landlock_readonly(const char *const *read, st_step *step);

/* Passing an open file from one process to another, over a socket. */
bool st_fd_send(int sock, int fd);
int st_fd_take(int sock); /* -1: none came */

/* ---- seccomp ---- */

typedef enum {
    ST_BLOCK_QUIETLY, /* blocked calls fail */
    ST_BLOCK_COUNTED, /* the same, reported to the listener that is returned */
    ST_BLOCK_GIT      /* also no sockets at all */
} st_block_mode;
/* Blocks calls that could weaken the sandbox. Returns 0, or the listener, or -1. */
int st_seccomp_block(st_block_mode mode, st_step *step);
/* True for system calls of another architecture. They are always refused. */
struct seccomp_data;
bool st_seccomp_is_foreign(const struct seccomp_data *d);
/* Makes calls that the kernel can refuse stop for the tracer. */
bool st_seccomp_trace(st_step *step);

/* ---- Waiting and counting ---- */

/* Passes signals on to the command. Call before starting it. */
void st_init_begin(void);
/* Runs as process 1 until the command has ended and nothing else is left. With
 * `listener` (-1: none), traces everything and counts refusals. Returns the
 * command's exit code. */
int st_init_wait(pid_t command, int listener, bool no_network, int64_t *refused);
/* Attaches the tracer to the command before it starts. */
bool st_init_trace(pid_t command);

#endif
