/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_SANDBOX_H
#define STANCH_SANDBOX_H

#include "stanch/policy.h"
#include "stanch/util.h"

/* One-line description of the backend, for --version. */
char *st_sandbox_describe(void);
/* Version recorded in receipts. */
char *st_sandbox_version(void);

/* Checks that containment can be enforced here. On failure `err` explains why
 * and the caller must exit with ST_EXIT_REFUSED without starting anything. */
bool st_sandbox_probe(st_err *err);

typedef struct {
    const st_policy *policy;
    const char *workspace;
    const char *git_dir; /* the repository's shared Git directory, or NULL */
    const char *home;
    const char *key_dir;
    char *const *command;
    const char *git_config; /* Git settings to use in place of the user's own */
    bool count;             /* Linux: count refusals exactly, at a cost */
} st_sandbox_spec;

typedef struct {
    int exit_code;
    int64_t refusal_count;     /* -1: not known exactly */
    int64_t refusal_count_min; /* -1: nothing is known */
    /* The command created files that other programs would act on, or this could
     * not be ruled out. No receipt may be signed for such a run. */
    bool planted;
} st_sandbox_result;

/* Runs the command and waits until every process it started has ended. False
 * means that containment failed and the command was never started. */
bool st_sandbox_run(const st_sandbox_spec *spec, st_sandbox_result *out, st_err *err);

/* Command line that confines Stanch's own Git commands, which may write only to
 * `tmp`. */
bool st_sandbox_for_git(const char *common_dir, const char *tmp, const char *key_dir,
                        st_strv *prefix, st_err *err);

/* Called by the proxy process before it reads anything: takes away whatever it
 * does not need, so that a flaw in it leads nowhere. */
bool st_sandbox_confine_proxy(st_err *err);

/* Runs the parts of Stanch that need a process of their own. Their names start
 * with "__", and argv[0] is that name. */
int st_sandbox_internal(int argc, char **argv);

#endif
