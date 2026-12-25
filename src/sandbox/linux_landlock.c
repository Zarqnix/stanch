/* SPDX-License-Identifier: Apache-2.0 */
/* The second wall around files. It knows nothing about the mounts, so a mistake
 * in one layer is caught by the other. */
#include "linux.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The headers of Ubuntu 22.04 know only version 1. */
#define NR_CREATE_RULESET 444
#define NR_ADD_RULE 445
#define NR_RESTRICT_SELF 446
#define ASK_VERSION 1U
#define RULE_PATH 1

#define FS_EXECUTE (UINT64_C(1) << 0)
#define FS_WRITE_FILE (UINT64_C(1) << 1)
#define FS_READ_FILE (UINT64_C(1) << 2)
#define FS_READ_DIR (UINT64_C(1) << 3)
#define FS_MAKE_CHAR (UINT64_C(1) << 6)
#define FS_MAKE_BLOCK (UINT64_C(1) << 11)
#define FS_TRUNCATE (UINT64_C(1) << 14)
#define FS_IOCTL_DEV (UINT64_C(1) << 15)
#define FS_UP_TO_V3 ((UINT64_C(1) << 15) - 1)
#define SCOPE_ALL 3U /* abstract sockets and signals, from version 6 */

struct ruleset_attr {
    uint64_t fs, net, scoped;
};
struct path_attr {
    uint64_t allowed;
    int32_t parent_fd;
} __attribute__((packed));

#define READ (FS_EXECUTE | FS_READ_FILE | FS_READ_DIR)
#define READ_WRITE (FS_UP_TO_V3 & ~(FS_MAKE_CHAR | FS_MAKE_BLOCK))
#define FOR_FILES (FS_EXECUTE | FS_WRITE_FILE | FS_READ_FILE | FS_TRUNCATE | FS_IOCTL_DEV)

long st_landlock_abi(void) {
    static long version; /* it cannot change while the system runs */
    if (version <= 0)
        version = syscall(NR_CREATE_RULESET, NULL, (size_t)0, ASK_VERSION);
    return version;
}

typedef struct {
    int fd;
    uint64_t handled;
} ruleset;

static bool begin(ruleset *r, bool scoped, st_step *step) {
    const long abi = st_landlock_abi();
    if (abi < ST_LANDLOCK_MIN) {
        if (abi >= 0)
            errno = EOPNOTSUPP;
        return st_failed(step, "use Landlock");
    }
    r->handled = FS_UP_TO_V3 | (abi >= 5 ? FS_IOCTL_DEV : 0);
    struct ruleset_attr a = {.fs = r->handled, .scoped = scoped && abi >= 6 ? SCOPE_ALL : 0};
    /* Older kernels accept only the part of the structure that they know. */
    size_t size = abi >= 6 ? sizeof a : abi >= 4 ? 16 : 8;
    r->fd = (int)syscall(NR_CREATE_RULESET, &a, size, 0);
    return r->fd >= 0 || st_failed(step, "create Landlock rules");
}

/* A path that does not exist, or that is locked, simply stays out of reach. */
static bool allow(const ruleset *r, const char *path, uint64_t rights, st_step *step) {
    struct path_attr a = {.allowed = rights & r->handled,
                          .parent_fd = open(path, O_PATH | O_CLOEXEC)};
    struct stat sb;
    if (a.parent_fd < 0)
        return errno == ENOENT || errno == EACCES || st_failed(step, "add a Landlock rule");
    bool ok = fstat(a.parent_fd, &sb) == 0;
    if (ok && !S_ISDIR(sb.st_mode))
        a.allowed &= FOR_FILES;
    ok = ok && syscall(NR_ADD_RULE, r->fd, RULE_PATH, &a, 0) == 0;
    if (!ok)
        st_failed(step, "add a Landlock rule");
    close(a.parent_fd);
    return ok;
}

static bool finish(const ruleset *r, bool ok, st_step *step) {
    if (ok && syscall(NR_RESTRICT_SELF, r->fd, 0) != 0)
        ok = st_failed(step, "apply Landlock rules");
    close(r->fd);
    return ok;
}

static bool allow_all(const ruleset *r, const st_strv *paths, uint64_t rights, st_step *step) {
    for (size_t i = 0; i < paths->n; i++)
        if (!allow(r, paths->v[i], rights, step))
            return false;
    return true;
}

bool st_landlock_plan(const st_plan *p, st_step *step) {
    static const struct {
        const char *path;
        uint64_t rights;
    } own[] = {{"/tmp", READ_WRITE},
               {"/var/tmp", READ_WRITE},
               {ST_RUN_DIR, READ},
               {"/proc", READ},
               {"/dev/fd", READ},
               {"/dev/shm", READ_WRITE},
               {"/dev/pts", FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE | FS_IOCTL_DEV},
               {"/dev/null", FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_IOCTL_DEV},
               {"/dev/zero", FS_READ_FILE | FS_WRITE_FILE | FS_IOCTL_DEV},
               {"/dev/full", FS_READ_FILE | FS_WRITE_FILE | FS_IOCTL_DEV},
               {"/dev/random", FS_READ_FILE | FS_IOCTL_DEV},
               {"/dev/urandom", FS_READ_FILE | FS_IOCTL_DEV},
               {"/dev/tty", FS_READ_FILE | FS_WRITE_FILE | FS_IOCTL_DEV}};
    ruleset r;
    if (!begin(&r, true, step))
        return false;
    bool ok = allow_all(&r, &p->read, READ, step) && allow_all(&r, &p->write, READ_WRITE, step);
    for (size_t i = 0; ok && i < sizeof own / sizeof *own; i++)
        ok = allow(&r, own[i].path, own[i].rights, step);
    return finish(&r, ok, step);
}

bool st_landlock_readonly(const char *const *read, st_step *step) {
    ruleset r;
    if (!begin(&r, false, step))
        return false;
    bool ok = allow(&r, "/dev/null", FS_READ_FILE | FS_WRITE_FILE, step);
    for (; ok && *read; read++)
        ok = allow(&r, *read, READ, step);
    return finish(&r, ok, step);
}

bool st_landlock_git(const char *const *write, st_step *step) {
    ruleset r;
    if (!begin(&r, true, step))
        return false;
    bool ok = allow(&r, "/", READ, step) &&
              allow(&r, "/dev/null", FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE, step);
    for (; ok && *write; write++)
        ok = allow(&r, *write, READ_WRITE, step);
    return finish(&r, ok, step);
}
