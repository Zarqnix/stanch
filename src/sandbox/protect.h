/* SPDX-License-Identifier: Apache-2.0 */
/* Finds the files in a workspace that need protection, for backends that can only
 * protect files by path and not by name (DESIGN.md section 6.2). */
#ifndef STANCH_PROTECT_H
#define STANCH_PROTECT_H

#include "stanch/util.h"

#include <sys/types.h>

typedef enum {
    ST_SHIELD_SECRET,   /* must not be readable */
    ST_SHIELD_READONLY, /* must not be changed */
    ST_SHIELD_PINNED,   /* may change inside, but must stay where it is */
} st_shield_kind;

typedef struct {
    char *path;
    st_shield_kind kind;
    bool dir;
    bool link;     /* a symbolic link: recorded, but nothing can be mounted on it */
    bool indirect; /* found through a link, so its own name is not special */
    dev_t dev;
    ino_t ino;
} st_shield;

typedef struct {
    st_shield *v;
    size_t n;
} st_shields;

/* Adds everything under `root` that needs protection. `root` must be resolved.
 * Without `writable`, only secrets matter. Names in `templates` are not secret. */
bool st_shields_scan(const char *root, bool writable, const st_strv *templates, st_shields *out,
                     st_err *err);
void st_shields_free(st_shields *s);

/* A name that does not exist cannot be protected, so the well-known names at the
 * top of the workspace are created for the length of a run. */
typedef struct {
    st_shield *v;
    size_t n;
} st_placeholders;
/* Adds a shield for each one. `git_ignore` receives the names that Git must not
 * pick up. */
bool st_placeholders_make(const char *workspace, st_placeholders *p, st_shields *shields,
                          st_buf *git_ignore, st_err *err);
/* Removes those that are still as they were made. */
void st_placeholders_remove(st_placeholders *p);

/* Run this once every process has ended. Protected names that appeared deeper in
 * the workspace are renamed, so that no other program acts on them. `renamed`
 * receives the original paths. */
bool st_shields_sweep(const char *root, const st_shields *before, st_strv *renamed, st_err *err);

#endif
