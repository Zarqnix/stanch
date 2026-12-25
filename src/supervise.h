/* SPDX-License-Identifier: Apache-2.0 */
/* Runs one child in its own process group, passes signals on to it, and shares
 * the terminal with it. */
#ifndef STANCH_SUPERVISE_H
#define STANCH_SUPERVISE_H

#include "stanch/util.h"

typedef struct st_supervisor st_supervisor;

/* Takes over signal handling. Call before starting the child. */
st_supervisor *st_supervise_begin(st_err *err);
/* In the child, after fork(): new process group, default signal handling. */
void st_supervise_child(void);
/* In the parent, after fork(): hands the terminal to the child. */
void st_supervise_adopt(st_supervisor *s, pid_t child);

/* Waits up to `timeout_ms` (-1: no limit) for the child to end, for a signal, or
 * for one of `fds` to become readable. Entries set to -1 are ignored. Returns
 * true once the child has ended. */
typedef void (*st_readable)(void *ctx, int index);
bool st_supervise_step(st_supervisor *s, const int *fds, int n_fds, st_readable cb, void *ctx,
                       int timeout_ms);
/* The child's exit status in shell form: its code, or 128 plus the signal. */
int st_supervise_status(const st_supervisor *s);
/* True if the child was given the terminal. */
bool st_supervise_has_terminal(const st_supervisor *s);
/* True if someone asked Stanch to stop. */
bool st_supervise_stopping(const st_supervisor *s);
/* Gives the terminal back and restores signal handling. */
void st_supervise_end(st_supervisor *s);

int st_exit_code(int wait_status);
int64_t st_now_ms(void);

#endif
