/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_GITSTATE_H
#define STANCH_GITSTATE_H

#include "stanch/util.h"

typedef struct {
    char *toplevel; /* NULL when not inside a work tree */
    char *head;     /* NULL when there are no commits yet */
} st_git_state;

/* Chooses the Git that everything below runs, never one that a command could have
 * planted. `writable`: further folders that commands can change, or NULL. Without
 * this call, the first use of Git makes the choice for its own repository. */
bool st_git_find(const char *repo, const st_strv *writable, st_err *err);

/* Makes an empty repository, without the user's settings. */
bool st_git_create(const char *dir, st_err *err);

/* Fails only if Git itself fails; "not a repository" is a normal result. */
bool st_git_inspect(const char *dir, st_git_state *out, st_err *err);
void st_git_state_free(st_git_state *g);

/* Hash of the changes between a commit and the current working tree. Leaves the
 * user's index and object store untouched. */
bool st_git_hash_worktree(const char *repo, const char *head, char out[65], st_err *err);
/* Hash of the changes between two commits. */
bool st_git_hash_commits(const char *repo, const char *from, const char *to, char out[65],
                         st_err *err);

/* Runs every later Git command behind `prefix`, with `tmp` for temporary files.
 * Both must stay valid. NULL switches this off again. */
void st_git_confine(const st_strv *prefix, const char *tmp);

/* Detects changes to the files that decide what Git executes. */
typedef struct {
    char *git_dir;    /* of this work tree */
    char *common_dir; /* shared by all of a repository's work trees */
    char *top;
    char hash[65];
} st_git_guard;
bool st_git_guard_begin(const char *toplevel, st_git_guard *g, st_err *err);
bool st_git_guard_unchanged(const st_git_guard *g);
void st_git_guard_free(st_git_guard *g);
/* The user's identity as a Git settings file, for use inside the sandbox where
 * the real one cannot be read. */
void st_git_identity(const char *dir, st_buf *config);

/* Resolves a user-supplied revision to a full commit ID. */
char *st_git_resolve_commit(const char *repo, const char *rev, st_err *err);
/* The nearest common ancestor. NULL if there is none, or if there are several:
 * `ambiguous` tells which. */
char *st_git_merge_base(const char *repo, const char *a, const char *b, bool *ambiguous,
                        st_err *err);
/* False for a shallow clone, in which Git can give wrong answers about history. */
bool st_git_is_complete(const char *repo, st_err *err);
/* 1: yes, 0: no, -1: error. */
int st_git_is_ancestor(const char *repo, const char *old, const char *new_, st_err *err);
/* The receipt paths are left out of the hash, so they may hold nothing but
 * receipts. `clean` is false if `to` adds or changes anything else there, or a file
 * that `accept` turns down. */
typedef bool (*st_accept)(void *ctx, const char *path, const st_buf *content, st_err *why);
bool st_git_check_excluded(const char *repo, const char *from, const char *to, st_accept accept,
                           void *ctx, bool *clean, st_err *err);

#endif
