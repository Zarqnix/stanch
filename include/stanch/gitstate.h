/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_GITSTATE_H
#define STANCH_GITSTATE_H

#include "stanch/util.h"

typedef struct {
    char *toplevel; /* NULL when not inside a work tree */
    char *head;     /* NULL when there are no commits yet */
} st_git_state;

/* Fails only if Git itself fails; "not a repository" is a normal result. */
bool st_git_inspect(const char *dir, st_git_state *out, st_err *err);
void st_git_state_free(st_git_state *g);

/* Hash of the changes between a commit and the current working tree. Leaves the
 * user's index and object store untouched. */
bool st_git_hash_worktree(const char *repo, const char *head, char out[65], st_err *err);
/* Hash of the changes between two commits. */
bool st_git_hash_commits(const char *repo, const char *from, const char *to, char out[65],
                         st_err *err);

/* Resolves a user-supplied revision to a full commit ID. */
char *st_git_resolve_commit(const char *repo, const char *rev, st_err *err);
char *st_git_merge_base(const char *repo, const char *a, const char *b, st_err *err);
/* 1: yes, 0: no, -1: error. */
int st_git_is_ancestor(const char *repo, const char *old, const char *new_, st_err *err);
/* The receipt paths are left out of the hash, so they may hold nothing but
 * receipts. Fails if `to` changes them in any other way. */
bool st_git_check_excluded(const char *repo, const char *from, const char *to, bool *clean,
                           st_err *err);

#endif
