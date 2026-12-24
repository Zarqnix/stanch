/* SPDX-License-Identifier: Apache-2.0 */
/* Counts refusals in the output of macOS's `log` command. Portable, so that it
 * can be tested and fuzzed on any system. */
#ifndef STANCH_REFUSALS_H
#define STANCH_REFUSALS_H

#include "stanch/util.h"

#define ST_MARKERS 3

/* What to look for. */
typedef struct {
    const char *tag;   /* text that this run's rules add to each report */
    const char *token; /* found only in the paths of Stanch's own test refusals */
    int64_t since;     /* ignore anything older than this Mach time */
} st_refusal_filter;

/* One reading of the log. It can miss events but never invents them. */
typedef struct {
    int64_t count;
    bool marker[ST_MARKERS];
} st_refusal_tally;

/* Adds one line of `log --style ndjson` output to the tally. */
void st_refusal_line(st_refusal_tally *t, const st_refusal_filter *f, const char *line, size_t n);

/* Splits a stream into lines. Overlong lines are dropped. */
typedef struct {
    st_buf line;
    bool skipping;
} st_refusal_reader;
void st_refusal_feed(st_refusal_reader *r, st_refusal_tally *t, const st_refusal_filter *f,
                     const char *data, size_t n);

/* The path of marker i is "<anything>/<token>.<i>". */
int st_refusal_markers(const st_refusal_tally *t);

/* The higher of two readings, or -1 if neither saw a marker, because then
 * nothing shows that the log was being read at all. */
int64_t st_refusal_minimum(const st_refusal_tally *a, const st_refusal_tally *b);

#endif
