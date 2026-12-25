/* SPDX-License-Identifier: Apache-2.0 */
#include "linux.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/openat2.h>
#include <net/if.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* The headers of Ubuntu 22.04 lack some of these. The numbers are the same on
 * every processor. */
#define NR_OPEN_TREE 428
#define NR_MOVE_MOUNT 429
#define NR_OPENAT2 437
#define NR_MOUNT_SETATTR 442
#define TREE_CLONE 1U
#define MOVE_FROM_FD 0x4U
#define MOVE_TO_FD 0x40U
#define ATTR_RDONLY 0x1U
#define ATTR_NOSUID 0x2U
#define ATTR_NODEV 0x4U
#define WHOLE_TREE 0x8000U /* AT_RECURSIVE */
struct attr {
    uint64_t set, clear, propagation, userns_fd;
};

/* ---- Namespaces ---- */

static bool write_file(const char *path, const char *text) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    bool ok = write(fd, text, strlen(text)) == (ssize_t)strlen(text);
    int e = errno;
    close(fd);
    errno = e;
    return ok;
}

bool st_ns_enter(int others, st_step *step) {
    const unsigned uid = geteuid(), gid = getegid();
    if (unshare(CLONE_NEWUSER | others) != 0)
        return st_failed(step, "create namespaces");
    char map[64];
    snprintf(map, sizeof map, "%u %u 1", uid, uid);
    if (!write_file("/proc/self/uid_map", map))
        return st_failed(step, "set up the user namespace");
    snprintf(map, sizeof map, "%u %u 1", gid, gid);
    if (!write_file("/proc/self/setgroups", "deny") || !write_file("/proc/self/gid_map", map))
        return st_failed(step, "set up the user namespace");
    return true;
}

bool st_ns_loopback(st_step *step) {
    struct ifreq r = {.ifr_flags = IFF_UP};
    memcpy(r.ifr_name, "lo", 3);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    bool ok = fd >= 0 && ioctl(fd, SIOCSIFFLAGS, &r) == 0;
    if (!ok)
        st_failed(step, "start the private network");
    if (fd >= 0)
        close(fd);
    return ok;
}

bool st_ns_drop_privileges(st_step *step) {
    for (unsigned long cap = 0; prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) == 0; cap++)
        ;
    if (errno != EINVAL) /* the answer after the last capability that exists */
        return st_failed(step, "limit capabilities");
    struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct none[2] = {{0}, {0}};
    if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 ||
        syscall(SYS_capset, &h, none) != 0)
        return st_failed(step, "drop capabilities");
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return st_failed(step, "give up new privileges");
    return true;
}

/* ---- Mounts ----
 *
 * Everything goes through file descriptors that were opened without following
 * symbolic links, because the workspace may hold links made by an earlier run. */

static int open_path(int at, const char *path) {
    struct open_how how = {.flags = O_PATH | O_CLOEXEC, .resolve = RESOLVE_NO_SYMLINKS};
    return (int)syscall(NR_OPENAT2, at, path, &how, sizeof how);
}

/* A detached copy of what is at `path`, with everything mounted below it. */
static int copy_tree(int at, const char *path, uint64_t attributes) {
    int fd = open_path(at, path);
    if (fd < 0)
        return -1;
    int tree = (int)syscall(NR_OPEN_TREE, fd, "",
                            TREE_CLONE | (unsigned)O_CLOEXEC | AT_EMPTY_PATH | WHOLE_TREE);
    int e = errno;
    close(fd);
    struct attr a = {.set = attributes};
    if (tree >= 0 && attributes &&
        syscall(NR_MOUNT_SETATTR, tree, "", AT_EMPTY_PATH | WHOLE_TREE, &a, sizeof a) != 0) {
        e = errno;
        close(tree);
        tree = -1;
    }
    errno = e;
    return tree;
}

/* Attaches a copy to `target`, and closes both. */
static bool attach(int tree, int target) {
    bool ok = tree >= 0 && target >= 0 &&
              syscall(NR_MOVE_MOUNT, tree, "", target, "", MOVE_FROM_FD | MOVE_TO_FD) == 0;
    int e = errno;
    if (tree >= 0)
        close(tree);
    if (target >= 0)
        close(target);
    errno = e;
    return ok;
}

static const char *relative(const char *path) {
    while (*path == '/')
        path++;
    return *path ? path : ".";
}

/* Opens `path` beneath the new root, creating what is missing. */
static int make_point(int root, const char *path, bool dir) {
    char *copy = st_strdup(relative(path)), *save = NULL;
    int at = dup(root);
    for (char *part = strtok_r(copy, "/", &save); part && at >= 0;) {
        char *following = strtok_r(NULL, "/", &save);
        int next = open_path(at, part);
        if (next < 0 && errno == ENOENT) {
            if (following || dir) {
                mkdirat(at, part, 0755);
            } else {
                int fd =
                    openat(at, part, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
                if (fd >= 0)
                    close(fd);
            }
            next = open_path(at, part);
        }
        int e = errno;
        close(at);
        errno = e;
        at = next;
        part = following;
    }
    free(copy);
    return at;
}

static bool is_dir(int fd) {
    struct stat sb;
    return fd >= 0 && fstat(fd, &sb) == 0 && S_ISDIR(sb.st_mode);
}

/* Shows `source` at `target` in the new root. */
static bool show(int root, const char *source, const char *target, uint64_t attributes) {
    int fd = open_path(AT_FDCWD, source);
    if (fd < 0)
        return false;
    bool dir = is_dir(fd);
    close(fd);
    int tree = copy_tree(AT_FDCWD, source, attributes);
    return tree >= 0 && attach(tree, make_point(root, target, dir));
}

/* Programs outside may still see these paths, so their state is not changed: the
 * protection is laid over them. */
static bool shield(int root, char kind, const char *path, const char *const blank[2]) {
    int target = open_path(root, relative(path));
    if (target < 0)
        return errno == ENOENT; /* removed since it was found */
    int tree =
        kind == 's'
            ? copy_tree(AT_FDCWD, blank[is_dir(target)], ATTR_RDONLY | ATTR_NOSUID | ATTR_NODEV)
            : copy_tree(root, relative(path), kind == 'r' ? ATTR_RDONLY : ATTR_NOSUID);
    return attach(tree, target);
}

/* The mount that a path belongs to. 0 if the path does not exist, and also with
 * `failed` set if the kernel gave no answer. */
static uint64_t mount_of(int root, const char *path, bool *failed) {
    struct statx sx;
    int fd = open_path(root, relative(path));
    if (fd < 0) {
        *failed = *failed || errno != ENOENT;
        return 0;
    }
    bool ok = statx(fd, "", AT_EMPTY_PATH, STATX_MNT_ID, &sx) == 0 &&
              (sx.stx_mask & STATX_MNT_ID) && sx.stx_mnt_id;
    *failed = *failed || !ok;
    close(fd);
    return ok ? sx.stx_mnt_id : 0;
}

/* True if whatever is created at `path` disappears after the run. */
static bool is_private(int root, const char *path, bool *failed) {
    char *parent = st_strdup(path);
    uint64_t id = 0;
    for (char *slash; !id && !*failed && (slash = strrchr(parent, '/')) != NULL;) {
        *slash = '\0';
        id = mount_of(root, parent, failed); /* the nearest directory that exists */
    }
    free(parent);
    return !*failed && (id == mount_of(root, "/", failed) || id == mount_of(root, "/tmp", failed) ||
                        id == mount_of(root, "/var/tmp", failed));
}

/* A directory that exists is covered. Otherwise a locked one takes its place, but
 * never in a directory that is shared with the host. */
static bool hide(int root, const char *path, const char *const blank[2]) {
    int fd = open_path(root, relative(path));
    if (fd >= 0) {
        close(fd);
        return shield(root, 's', path, blank);
    }
    bool failed = errno != ENOENT;
    if (failed || !is_private(root, path, &failed))
        return !failed;
    fd = make_point(root, path, true);
    bool ok = fd >= 0 && fchmodat(root, relative(path), 0, 0) == 0;
    if (fd >= 0)
        close(fd);
    return ok;
}

static bool special(const char *type, const char *new_root, const char *name, unsigned long flags,
                    const char *data) {
    char *path = st_asprintf("%s%s", new_root, name);
    bool ok =
        (mkdir(path, 0755) == 0 || errno == EEXIST) && mount(type, path, type, flags, data) == 0;
    int e = errno;
    free(path);
    errno = e;
    return ok;
}

static bool add_devices(int root, const char *new_root, st_step *step) {
    static const char *const nodes[] = {"/dev/null",   "/dev/zero",    "/dev/full",
                                        "/dev/random", "/dev/urandom", "/dev/tty"};
    for (size_t i = 0; i < sizeof nodes / sizeof *nodes; i++)
        if (!show(root, nodes[i], nodes[i], ATTR_NOSUID))
            return st_failed(step, "provide devices");
    static const char *const links[][2] = {{"/proc/self/fd", "dev/fd"},
                                           {"/proc/self/fd/0", "dev/stdin"},
                                           {"/proc/self/fd/1", "dev/stdout"},
                                           {"/proc/self/fd/2", "dev/stderr"},
                                           {"pts/ptmx", "dev/ptmx"}};
    for (size_t i = 0; i < sizeof links / sizeof *links; i++)
        if (symlinkat(links[i][0], root, links[i][1]) != 0)
            return st_failed(step, "provide devices");
    if (!special("devpts", new_root, "/dev/pts", MS_NOSUID | MS_NOEXEC,
                 "newinstance,ptmxmode=0666,mode=0620") ||
        !special("tmpfs", new_root, "/dev/shm", MS_NOSUID | MS_NODEV, "mode=1777"))
        return st_failed(step, "provide devices");
    return true;
}

static bool fill_root(const st_plan *p, int root, const char *new_root, st_step *step) {
    const char *private_dir = p->settings.v[ST_PLAN_ROOT];
    const uint64_t safe = ATTR_NOSUID | ATTR_NODEV;
    static const char *const own[][2] = {
        {"tmp", "/tmp"}, {"vartmp", "/var/tmp"}, {"run", ST_RUN_DIR}};
    for (size_t i = 0; i < 3; i++) {
        char *source = st_asprintf("%s/%s", private_dir, own[i][0]);
        bool ok = show(root, source, own[i][1], i == 2 ? safe | ATTR_RDONLY : safe);
        free(source);
        if (!ok)
            return st_failed(step, "provide temporary directories");
    }
    /* Both lists are sorted, so a directory comes before what is inside it. */
    size_t r = 0, w = 0;
    while (r < p->read.n || w < p->write.n) {
        bool reading =
            w == p->write.n || (r < p->read.n && strcmp(p->read.v[r], p->write.v[w]) < 0);
        const char *path = reading ? p->read.v[r++] : p->write.v[w++];
        if (!show(root, path, path, reading ? safe | ATTR_RDONLY : safe))
            return st_failed(step, "show an allowed path");
    }
    for (size_t i = 0; i < p->links.n; i += 2) {
        char *parent = st_strdup(p->links.v[i]);
        *strrchr(parent, '/') = '\0';
        int at = make_point(root, parent, true);
        bool ok =
            at >= 0 && (symlinkat(p->links.v[i + 1], at, strrchr(p->links.v[i], '/') + 1) == 0 ||
                        errno == EEXIST || errno == EROFS || errno == EACCES);
        free(parent);
        if (at >= 0)
            close(at);
        if (!ok)
            return st_failed(step, "provide a symbolic link");
    }
    if (!special("proc", new_root, "/proc", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY, NULL))
        return st_failed(step, "mount /proc");
    int home = make_point(root, p->settings.v[ST_PLAN_HOME], true);
    if (home < 0)
        return st_failed(step, "provide a home directory");
    close(home);
    return add_devices(root, new_root, step);
}

static bool protect(const st_plan *p, int root, st_step *step) {
    char *file = st_asprintf("%s/blank-file", p->settings.v[ST_PLAN_ROOT]);
    char *dir = st_asprintf("%s/blank-dir", p->settings.v[ST_PLAN_ROOT]);
    const char *const blank[2] = {file, dir};
    bool ok = true;
    for (size_t i = 0; ok && i < p->shields.n; i++)
        ok = shield(root, p->shields.v[i][0], p->shields.v[i] + 1, blank);
    for (size_t i = 0; ok && i < p->hidden.n; i++)
        ok = hide(root, p->hidden.v[i], blank);
    if (!ok)
        st_failed(step, "protect a file");
    free(file);
    free(dir);
    return ok;
}

bool st_ns_build_root(const st_plan *p, st_step *step) {
    char *new_root = st_asprintf("%s/new", p->settings.v[ST_PLAN_ROOT]);
    bool ok = false;
    int root = -1;
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) {
        st_failed(step, "separate the mounts");
        goto out;
    }
    if (mount("stanch", new_root, "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755,size=16m") != 0 ||
        (root = open_path(AT_FDCWD, new_root)) < 0) {
        st_failed(step, "create a new root");
        goto out;
    }
    if (!fill_root(p, root, new_root, step) || !protect(p, root, step))
        goto out;
    /* Swap the roots. The old one ends up on top of the new one, and is removed
     * together with everything that was only reachable through it. */
    const struct attr locked = {.set = ATTR_RDONLY | ATTR_NOSUID | ATTR_NODEV};
    if (fchdir(root) != 0 || syscall(SYS_pivot_root, ".", ".") != 0 ||
        umount2(".", MNT_DETACH) != 0 || chdir("/") != 0) {
        st_failed(step, "switch to the new root");
        goto out;
    }
    if (syscall(NR_MOUNT_SETATTR, AT_FDCWD, "/", 0, &locked, sizeof locked) != 0) {
        st_failed(step, "lock the new root");
        goto out;
    }
    if (chdir(p->settings.v[ST_PLAN_CWD]) != 0) {
        st_failed(step, "enter the working directory");
        goto out;
    }
    ok = true;
out:
    if (root >= 0)
        close(root);
    free(new_root);
    return ok;
}

bool st_ns_hide(const char *dir, st_step *step) {
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
        return st_failed(step, "separate the mounts");
    if (mount("tmpfs", dir, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY, "mode=0") != 0)
        return st_failed(step, "hide the signing key");
    if (mount("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RDONLY,
              "mode=0755") != 0)
        return st_failed(step, "hide /run");
    return true;
}
