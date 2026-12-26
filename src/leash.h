/* SPDX-License-Identifier: Apache-2.0 */
/* `stanch mcp` is two processes, because clients such as Claude Code kill their
 * servers about half a second after they finish. Nothing can act on SIGKILL, so
 * the first process only waits and passes signals on. The second does the work.
 * When the first is gone, the second kills the server, writes the receipt and
 * ends, all within a fixed time [R41]. */
#ifndef STANCH_LEASH_H
#define STANCH_LEASH_H

#include "stanch/util.h"

/* Starts the second process, and returns only there. The first one ends with the
 * second one's exit code. If the first is killed, the second lives for at most
 * `limit_s` more seconds, whatever it is waiting for. */
bool st_leash_start(unsigned limit_s, st_err *err);

/* True once the first process is gone. Always false without st_leash_start(). */
bool st_leash_broken(void);
/* True once the client has asked for the end, or has forced it. Being asked again
 * does not end the second process, because it may be writing the receipt. */
bool st_leash_stopping(void);
/* `deadline`, or an earlier time if the first process is gone. */
int64_t st_leash_deadline(int64_t deadline);
/* Becomes readable when the first process is gone. -1 if there is nothing to watch. */
int st_leash_fd(void);
/* Looks again, in case the system's signal did not arrive. */
void st_leash_check(void);

/* Children in process groups of their own, which must not outlive this process.
 * The command is killed as soon as the first process is gone, the others at the
 * end of the time limit. */
void st_leash_track(pid_t pid, bool command);
void st_leash_untrack(pid_t pid);

#endif
