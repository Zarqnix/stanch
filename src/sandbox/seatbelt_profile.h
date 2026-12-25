/* SPDX-License-Identifier: Apache-2.0 */
/* Writes the rules that macOS enforces. Portable, so that it can be tested on
 * any system. */
#ifndef STANCH_SEATBELT_PROFILE_H
#define STANCH_SEATBELT_PROFILE_H

#include "stanch/policy.h"
#include "stanch/util.h"

/* All paths are absolute with symbolic links resolved. */
typedef struct {
    const st_policy *policy;
    const st_strv *read;  /* the policy's extra paths, resolved */
    const st_strv *write; /* likewise */
    const char *tag;      /* added to every reported refusal: [a-z0-9-] only */
    const char *workspace;
    const char *git_dir; /* outside the workspace in a linked worktree, or NULL */
    const char *home;
    const char *key_dir;
    const char *private_tmp;
    const char *self;       /* the stanch executable */
    const char *tty;        /* NULL when there is no terminal */
    const st_strv *streams; /* files that are the command's input or output */
    int proxy_port;         /* with a host allowlist: the only reachable port */
} st_profile_spec;

/* `params` receives "-D", "NAME=value" pairs for sandbox-exec. Paths only ever
 * travel this way, so nothing in a path can change the rules. */
/* For the allowlist proxy: the network and nothing to write, nor any secrets. */
void st_profile_proxy(const char *home, const char *key_dir, st_buf *rules, st_strv *params);
void st_profile_command(const st_profile_spec *s, st_buf *rules, st_strv *params);
/* For Stanch's own Git commands after a run: no network, and writes only to
 * `tmp` and to Git LFS's store. */
void st_profile_git(const char *tag, const char *common_dir, const char *tmp, const char *key_dir,
                    st_buf *rules, st_strv *params);
/* For the marker process: refuses reads below `markers` and nothing else. */
void st_profile_marker(const char *tag, const char *markers, st_buf *rules, st_strv *params);

#endif
