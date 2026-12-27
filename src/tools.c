/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/tools.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

/* The system's folders. The sandbox shows the same ones, read-only. */
static const char *const system_dirs[] = {"/usr", "/bin", "/sbin", "/opt", NULL};

char *st_self_path(void) {
#ifdef __APPLE__
    uint32_t n = 0;
    _NSGetExecutablePath(NULL, &n);
    char *raw = st_malloc(n + 1);
    char *real = _NSGetExecutablePath(raw, &n) == 0 ? realpath(raw, NULL) : NULL;
    free(raw);
    return real;
#else
    return realpath("/proc/self/exe", NULL);
#endif
}

/* Homebrew's folders belong to the user, and /opt/homebrew is itself a repository. */
static const char *const brew_roots[] = {"/opt/homebrew", "/usr/local", NULL};
static const char *const brew_dirs[] = {"/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin",
                                        "/usr/local/sbin", NULL};

static bool within(const char *path, const char *dir) {
    size_t n = strlen(dir);
    return strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

static bool listed(const char *const *list, const char *path) {
    for (; *list; list++)
        if (strcmp(*list, path) == 0)
            return true;
    return false;
}

static bool in_system(const char *path) {
    for (const char *const *d = system_dirs; *d; d++)
        if (within(path, *d))
            return true;
    return false;
}

bool st_tools_is_repository(const char *dir) {
    char *git = st_asprintf("%s/.git", dir);
    struct stat sb;
    bool yes = lstat(git, &sb) == 0;
    free(git);
    return yes;
}

/* Cuts off the last part of a path. False once only the root is left. */
static bool go_up(char *path) {
    char *slash = strrchr(path, '/');
    if (!slash || slash == path)
        return false;
    *slash = '\0';
    return true;
}

/* True for a path in any repository, not only this one: the folder of another
 * project can still be on PATH. */
static bool in_repository(const char *path) {
    char *p = st_strdup(path);
    bool found = false;
    do
        found = !listed(brew_roots, p) && st_tools_is_repository(p);
    while (!found && go_up(p));
    free(p);
    return found;
}

/* `real` must be resolved. */
static bool trusted(const char *real, const st_strv *workspaces) {
    for (size_t i = 0; i < workspaces->n; i++)
        if (within(real, workspaces->v[i]))
            return false;
    return in_system(real) && !in_repository(real);
}

/* Resolves a folder of PATH, or returns NULL if a command could have written there. */
static char *trusted_dir(const char *entry, const st_strv *workspaces) {
    char *real = entry[0] == '/' ? realpath(entry, NULL) : NULL;
    struct stat sb;
    if (real && trusted(real, workspaces) && stat(real, &sb) == 0 && S_ISDIR(sb.st_mode) &&
        (listed(brew_dirs, real) || (sb.st_uid == 0 && !(sb.st_mode & 022))))
        return real;
    free(real);
    return NULL;
}

/* Adds a folder, and every repository that it is part of. */
void st_tools_add_workspace(st_strv *workspaces, const char *dir) {
    char *real = realpath(dir, NULL);
    if (!real || strcmp(real, "/") == 0) {
        free(real);
        return;
    }
    st_strv_add(workspaces, real);
    do
        if (st_tools_is_repository(real))
            st_strv_add(workspaces, real);
    while (go_up(real));
    free(real);
}

bool st_tools_find(const char *name, const char *path, const st_strv *workspaces, char **file,
                   char **dirs) {
    st_buf kept = {0};
    st_buf_str(&kept, "");
    *file = NULL;
    for (const char *s = path ? path : ""; *s;) {
        size_t n = strcspn(s, ":");
        char *entry = st_strndup(s, n), *dir = trusted_dir(entry, workspaces);
        if (dir) {
            if (kept.len)
                st_buf_ch(&kept, ':');
            st_buf_str(&kept, dir);
        }
        if (dir && !*file) {
            char *candidate = st_asprintf("%s/%s", dir, name);
            char *real = realpath(candidate, NULL); /* a link can lead anywhere */
            struct stat sb;
            if (real && trusted(real, workspaces) && stat(real, &sb) == 0 && S_ISREG(sb.st_mode) &&
                access(real, X_OK) == 0)
                *file = st_strdup(candidate);
            free(real);
            free(candidate);
        }
        free(dir);
        free(entry);
        s += n + (s[n] == ':');
    }
    if (!*file) {
        st_buf_free(&kept);
        return false;
    }
    *dirs = kept.p;
    return true;
}
