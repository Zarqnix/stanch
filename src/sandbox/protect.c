/* SPDX-License-Identifier: Apache-2.0 */
#include "protect.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define BLOCKED_SUFFIX ".stanch-blocked"
#define MAX_DEPTH 200

/* Files that can make other tools run programs later. The macOS rules in
 * seatbelt_profile.c protect the same names. */
static const char *const readonly_names[] = {".idea",   ".mcp.json",   ".stanch",
                                             ".vscode", "stanch.toml", "stanch_receipt.json"};
static const char *const git_names[] = {"commondir", "config", "config.worktree", "gitdir",
                                        "hooks",     "info",   "modules",         "worktrees"};
static const char *const claude_names[] = {"settings.json", "settings.local.json"};
#define N(a) (sizeof(a) / sizeof *(a))

typedef struct {
    const char *root;
    const st_strv *templates;
    bool writable;
    bool sweeping; /* the run is over */
    st_shields *out;
    st_err *err;
} scan;

static bool listed(const char *const *names, size_t n, const char *name) {
    for (size_t i = 0; i < n; i++)
        if (strcasecmp(names[i], name) == 0)
            return true;
    return false;
}

static bool is_secret(const scan *s, const char *name) {
    if (strncasecmp(name, ".env", 4) != 0 || (name[4] != '\0' && name[4] != '.'))
        return false;
    return !s->templates || !st_strv_has(s->templates, name);
}

static bool has_shield(const st_shields *s, const char *path) {
    for (size_t i = 0; i < s->n; i++)
        if (strcmp(s->v[i].path, path) == 0)
            return true;
    return false;
}

static st_shield make_shield(const char *path, st_shield_kind kind, const struct stat *sb) {
    return (st_shield){.path = st_strdup(path),
                       .kind = kind,
                       .dir = S_ISDIR(sb->st_mode),
                       .link = S_ISLNK(sb->st_mode),
                       .dev = sb->st_dev,
                       .ino = sb->st_ino};
}

static void append(st_shields *s, st_shield one) {
    s->v = st_realloc(s->v, (s->n + 1) * sizeof *s->v);
    s->v[s->n++] = one;
}

static void append_indirect(st_shields *s, const char *path, st_shield_kind kind,
                            const struct stat *sb) {
    append(s, make_shield(path, kind, sb));
    s->v[s->n - 1].indirect = true;
}

static bool inside(const char *root, const char *path) {
    size_t n = strlen(root);
    return strncmp(path, root, n) == 0 && path[n] == '/';
}

/* Adds an existing entry. For a symbolic link, what it leads to counts as well. */
static bool add(const scan *s, const char *path, st_shield_kind kind) {
    struct stat sb;
    if (lstat(path, &sb) != 0) {
        if (errno == ENOENT)
            return true;
        st_err_set(s->err, "cannot examine %.300s: %s", path, strerror(errno));
        return false;
    }
    append(s->out, make_shield(path, kind, &sb));
    if (S_ISLNK(sb.st_mode)) {
        char *target = realpath(path, NULL);
        if (target && inside(s->root, target) && lstat(target, &sb) == 0)
            append_indirect(s->out, target, kind, &sb);
        free(target);
    }
    return true;
}

static bool add_children(const scan *s, const char *dir, const char *const *names, size_t n) {
    bool ok = true;
    for (size_t i = 0; ok && i < n; i++) {
        char *path = st_asprintf("%s/%s", dir, names[i]);
        ok = add(s, path, ST_SHIELD_READONLY);
        free(path);
    }
    return ok;
}

/* Decides about one entry. `descend` tells whether to look inside. */
static bool examine(const scan *s, const char *path, const char *name, bool dir, bool *descend) {
    *descend = dir;
    if (is_secret(s, name)) {
        *descend = false;
        return add(s, path, ST_SHIELD_SECRET);
    }
    if (strcasecmp(name, ".git") == 0) {
        *descend = false;
        if (!s->writable)
            return true;
        return add(s, path, dir ? ST_SHIELD_PINNED : ST_SHIELD_READONLY) &&
               (!dir || add_children(s, path, git_names, N(git_names)));
    }
    if (!s->writable)
        return true;
    if (strcasecmp(name, ".claude") == 0)
        return add(s, path, dir ? ST_SHIELD_PINNED : ST_SHIELD_READONLY) &&
               (!dir || add_children(s, path, claude_names, N(claude_names)));
    if (listed(readonly_names, N(readonly_names), name))
        return add(s, path, ST_SHIELD_READONLY);
    return true;
}

/* Calls `visit` for each entry below the directory `fd`, which it closes. */
typedef bool (*visitor)(void *ctx, const char *path, const char *name, const struct dirent *e,
                        bool dir, bool *descend);

static int open_dir(int at, const char *name) {
    return openat(at, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static bool walk(int fd, const char *path, int depth, visitor visit, void *ctx, const scan *s) {
    DIR *d = fdopendir(fd);
    if (!d) {
        st_err_set(s->err, "cannot examine %.300s: %s", path, strerror(errno));
        close(fd);
        return false;
    }
    bool ok = true;
    for (;;) {
        errno = 0;
        const struct dirent *e = readdir(d);
        if (!e) {
            if (errno) {
                st_err_set(s->err, "cannot read %.300s: %s", path, strerror(errno));
                ok = false;
            }
            break;
        }
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        bool dir = e->d_type == DT_DIR, descend = dir;
        struct stat sb;
        if (e->d_type == DT_UNKNOWN)
            dir =
                fstatat(dirfd(d), e->d_name, &sb, AT_SYMLINK_NOFOLLOW) == 0 && S_ISDIR(sb.st_mode);
        char *child = st_asprintf("%s/%s", path, e->d_name);
        ok = visit(ctx, child, e->d_name, e, dir, &descend);
        if (ok && descend) {
            int sub = open_dir(dirfd(d), e->d_name);
            if (sub < 0 && errno == EACCES && s->sweeping &&
                fchmodat(dirfd(d), e->d_name, 0700, 0) == 0)
                sub = open_dir(dirfd(d), e->d_name); /* the command may have locked it */
            if (sub >= 0 && depth < MAX_DEPTH) {
                ok = walk(sub, child, depth + 1, visit, ctx, s);
            } else if (sub >= 0 || errno == EACCES) {
                /* What cannot be examined must not be used. The command could unlock
                 * a locked directory, for example. */
                if (sub >= 0)
                    close(sub);
                ok = has_shield(s->out, child) || add(s, child, ST_SHIELD_SECRET);
            } else if (errno != ENOENT) {
                st_err_set(s->err, "cannot open %.300s: %s", child, strerror(errno));
                ok = false;
            }
        }
        free(child);
        if (!ok)
            break;
    }
    closedir(d);
    return ok;
}

static bool visit_name(void *ctx, const char *path, const char *name, const struct dirent *e,
                       bool dir, bool *descend) {
    (void)e;
    return examine(ctx, path, name, dir, descend);
}

/* Another name for a protected file would be a way round the protection. */
static bool visit_hard_link(void *ctx, const char *path, const char *name, const struct dirent *e,
                            bool dir, bool *descend) {
    const scan *s = ctx;
    *descend = dir && strcasecmp(name, ".git") != 0;
    if (dir)
        return true;
    for (size_t i = 0, n = s->out->n; i < n; i++) {
        const st_shield known = s->out->v[i];
        struct stat sb;
        if (known.dir || known.link || known.ino != e->d_ino || has_shield(s->out, path) ||
            lstat(path, &sb) != 0 || sb.st_dev != known.dev || sb.st_ino != known.ino)
            continue;
        append_indirect(s->out, path, known.kind, &sb);
    }
    return true;
}

static bool walk_root(scan *s, visitor visit) {
    int fd = open_dir(AT_FDCWD, s->root);
    if (fd < 0) {
        st_err_set(s->err, "cannot open %.300s: %s", s->root, strerror(errno));
        return false;
    }
    return walk(fd, s->root, 0, visit, s, s);
}

static bool scan_root(scan s) {
    const char *root = s.root;
    st_shields *out = s.out;
    st_err *err = s.err;
    struct stat sb;
    if (lstat(root, &sb) != 0) {
        st_err_set(err, "cannot examine %.300s: %s", root, strerror(errno));
        return false;
    }
    if (!S_ISDIR(sb.st_mode)) {
        const char *slash = strrchr(root, '/');
        bool descend;
        return examine(&s, root, slash ? slash + 1 : root, false, &descend);
    }
    const size_t first = out->n;
    if (!walk_root(&s, visit_name))
        return false;
    for (size_t i = first; i < out->n; i++)
        if (!out->v[i].dir && !out->v[i].link && lstat(out->v[i].path, &sb) == 0 && sb.st_nlink > 1)
            return walk_root(&s, visit_hard_link);
    return true;
}

bool st_shields_scan(const char *root, bool writable, const st_strv *templates, st_shields *out,
                     st_err *err) {
    return scan_root(
        (scan){.root = root, .templates = templates, .writable = writable, .out = out, .err = err});
}

void st_shields_free(st_shields *s) {
    for (size_t i = 0; i < s->n; i++)
        free(s->v[i].path);
    free(s->v);
    *s = (st_shields){0};
}

/* ---- Placeholders ---- */

/* Creates one entry, unless something is already there. */
static bool place(const char *dir, const char *name, const char *content, st_placeholders *p,
                  st_shields *shields, st_shield_kind kind, st_err *err) {
    char *path = st_asprintf("%s/%s", dir, name);
    struct stat sb;
    bool ok = true;
    int fd = -1;
    if (lstat(path, &sb) == 0)
        goto out;
    if (content) {
        fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        ok = fd >= 0 && write(fd, content, strlen(content)) == (ssize_t)strlen(content);
    } else {
        ok = mkdir(path, 0700) == 0;
    }
    ok = ok && lstat(path, &sb) == 0;
    if (ok) {
        p->v = st_realloc(p->v, (p->n + 1) * sizeof *p->v);
        p->v[p->n++] = make_shield(path, kind, &sb);
        append(shields, make_shield(path, kind, &sb));
    } else if (errno == EACCES || errno == EROFS || errno == EPERM) {
        ok = true; /* then the command cannot create it either */
    } else {
        st_err_set(err, "cannot create %.300s: %s", path, strerror(errno));
    }
out:
    if (fd >= 0)
        close(fd);
    free(path);
    return ok;
}

static bool is_dir(const char *path) {
    struct stat sb;
    return lstat(path, &sb) == 0 && S_ISDIR(sb.st_mode);
}

bool st_placeholders_make(const char *workspace, st_placeholders *p, st_shields *shields,
                          st_buf *git_ignore, st_err *err) {
    char *git = st_asprintf("%s/.git", workspace), *claude = st_asprintf("%s/.claude", workspace);
    const size_t first = p->n;
    bool ok = place(workspace, ".idea", NULL, p, shields, ST_SHIELD_READONLY, err) &&
              place(workspace, ".vscode", NULL, p, shields, ST_SHIELD_READONLY, err) &&
              place(workspace, ".stanch", NULL, p, shields, ST_SHIELD_READONLY, err) &&
              place(workspace, "stanch.toml", "", p, shields, ST_SHIELD_READONLY, err) &&
              place(workspace, "stanch_receipt.json", "", p, shields, ST_SHIELD_READONLY, err) &&
              /* An empty file is not valid JSON, and agents read these. */
              place(workspace, ".mcp.json", "{}\n", p, shields, ST_SHIELD_READONLY, err) &&
              place(workspace, ".claude", NULL, p, shields, ST_SHIELD_PINNED, err);
    for (size_t i = 0; ok && is_dir(claude) && i < N(claude_names); i++)
        ok = place(claude, claude_names[i], "{}\n", p, shields, ST_SHIELD_READONLY, err);
    if (ok && is_dir(git))
        /* Git would act on an empty "commondir", so that one is left to the sweep. */
        ok = place(git, "hooks", NULL, p, shields, ST_SHIELD_READONLY, err) &&
             place(git, "info", NULL, p, shields, ST_SHIELD_READONLY, err) &&
             place(git, "modules", NULL, p, shields, ST_SHIELD_READONLY, err) &&
             place(git, "worktrees", NULL, p, shields, ST_SHIELD_READONLY, err) &&
             place(git, "config.worktree", "", p, shields, ST_SHIELD_READONLY, err);
    else
        ok = ok && place(workspace, ".git", NULL, p, shields, ST_SHIELD_READONLY, err);
    for (size_t i = first; ok && i < p->n; i++) {
        if (p->v[i].dir || inside(git, p->v[i].path))
            continue;
        st_buf_str(git_ignore, p->v[i].path + strlen(workspace));
        st_buf_ch(git_ignore, '\n');
    }
    free(git);
    free(claude);
    return ok;
}

void st_placeholders_remove(st_placeholders *p) {
    for (size_t i = p->n; i-- > 0;) {
        struct stat sb;
        const st_shield *s = &p->v[i];
        /* A directory goes only if it is empty, and a file only if it is the same. */
        if (lstat(s->path, &sb) == 0 && sb.st_dev == s->dev && sb.st_ino == s->ino &&
            S_ISDIR(sb.st_mode) == s->dir && (s->dir || sb.st_size <= 3))
            (void)(s->dir ? rmdir(s->path) : unlink(s->path));
        free(p->v[i].path);
    }
    free(p->v);
    *p = (st_placeholders){0};
}

/* ---- After the run ---- */

static bool known_before(const st_shields *before, const st_shield *s) {
    for (size_t i = 0; i < before->n; i++)
        if (before->v[i].dev == s->dev && before->v[i].ino == s->ino)
            return true;
    return false;
}

/* Renames, but fails with EEXIST rather than replace anything. */
static bool rename_to_free(const char *path, const char *to) {
#ifdef __APPLE__
    if (renamex_np(path, to, RENAME_EXCL) == 0)
        return true;
    if (errno != ENOTSUP)
        return false;
#else
    if (renameat2(AT_FDCWD, path, AT_FDCWD, to, RENAME_NOREPLACE) == 0)
        return true;
    if (errno != EINVAL)
        return false;
#endif
    /* This file system cannot do both in one step. */
    struct stat sb;
    if (lstat(to, &sb) == 0) {
        errno = EEXIST;
        return false;
    }
    return errno == ENOENT && rename(path, to) == 0;
}

static bool set_aside(const char *path) {
    for (int i = 0; i < 1000; i++) {
        char *to = i ? st_asprintf("%s" BLOCKED_SUFFIX "-%d", path, i)
                     : st_asprintf("%s" BLOCKED_SUFFIX, path);
        const bool done = rename_to_free(path, to);
        const int why = errno;
        free(to);
        errno = why;
        if (done || why != EEXIST)
            return done;
    }
    return false;
}

bool st_shields_sweep(const char *root, const st_shields *before, st_strv *renamed, st_err *err) {
    st_shields now = {0};
    bool ok = scan_root(
        (scan){.root = root, .writable = true, .sweeping = true, .out = &now, .err = err});
    const char *last = NULL; /* parents come before what they contain */
    for (size_t i = 0; ok && i < now.n; i++) {
        const st_shield *s = &now.v[i];
        const char *name = strrchr(s->path, '/') + 1;
        /* A new .env holds no secret, and a new .claude does nothing by itself. */
        if (s->kind == ST_SHIELD_SECRET || s->indirect || known_before(before, s) ||
            strcasecmp(name, ".claude") == 0 || (last && inside(last, s->path)) ||
            st_strv_has(renamed, s->path))
            continue;
        if (!set_aside(s->path)) {
            st_err_set(err, "cannot rename %.300s: %s", s->path, strerror(errno));
            ok = false;
        }
        st_strv_add(renamed, s->path);
        last = renamed->v[renamed->n - 1];
    }
    st_shields_free(&now);
    return ok;
}
