/* SPDX-License-Identifier: Apache-2.0 */
/* Reads refusals from the macOS log in two ways, because each can miss events
 * that the other has. Reading it needs an administrator account. */
#ifndef STANCH_MACOS_LOG_H
#define STANCH_MACOS_LOG_H

#include "refusals.h"

#include <time.h>

typedef struct st_live_log st_live_log;

/* Never fails: without access, the log just stays empty. */
st_live_log *st_live_log_start(const st_refusal_filter *f);
void st_live_log_filter(st_live_log *l, const st_refusal_filter *f);
int st_live_log_fd(const st_live_log *l); /* -1 once it has ended */
void st_live_log_read(st_live_log *l);
/* True if every marker has arrived or no more can. */
bool st_live_log_complete(const st_live_log *l);
st_refusal_tally st_live_log_stop(st_live_log *l);

/* Reads everything saved since `began`, waiting a few seconds for the markers. */
void st_saved_log_read(const st_refusal_filter *f, time_t began, st_refusal_tally *out);

#endif
