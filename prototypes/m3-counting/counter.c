/* SPDX-License-Identifier: Apache-2.0 */
/* Prototype: counts refused system calls of a confined process tree.
 *
 *   counter [-m bare|confine|count|count-stat] [-n] [-p] [-s MICROSECONDS] [-r PATH]... [-w PATH]...
 *           [-o FILE] -- command...
 *   -n allows the network; -p allows ptrace; -s polls before sleeping
 *
 * Landlock refuses; ptrace only reads the results. A few calls that a sandbox
 * blocks outright go to a seccomp listener, which refuses and counts them.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/ptrace.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

long ptrace(int, ...); /* <sys/ptrace.h> clashes with <linux/ptrace.h> */

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#error "unsupported processor"
#endif

#define N(a) (sizeof(a) / sizeof *(a))
#define DIE(...) (fprintf(stderr, __VA_ARGS__), fprintf(stderr, ": %s\n", strerror(errno)), _exit(125))

enum mode { BARE, CONFINE, COUNT, COUNT_STAT };

/* Calls whose result the kernel may turn into a refusal. */
static const int core[] = {
#ifdef __x86_64__
    __NR_open, __NR_creat, __NR_unlink, __NR_rename, __NR_mkdir, __NR_rmdir, __NR_link, __NR_symlink,
    __NR_mknod, __NR_chmod, __NR_chown, __NR_lchown, __NR_utime, __NR_utimes, __NR_futimesat,
    __NR_renameat,
#endif
    __NR_openat, __NR_openat2, __NR_open_by_handle_at, __NR_unlinkat, __NR_renameat2, __NR_mkdirat,
    __NR_linkat, __NR_symlinkat, __NR_mknodat, __NR_truncate, __NR_ftruncate, __NR_fchmodat,
    __NR_fchownat, __NR_utimensat, __NR_setxattr, __NR_lsetxattr, __NR_removexattr,
    __NR_lremovexattr, __NR_execve, __NR_execveat, __NR_connect, __NR_bind};

/* Asking about files. Very frequent. */
static const int stats[] = {
#ifdef __x86_64__
    __NR_stat, __NR_lstat, __NR_access, __NR_readlink,
#endif
    __NR_newfstatat, __NR_statx, __NR_faccessat, __NR_faccessat2, __NR_readlinkat, __NR_statfs,
    __NR_getxattr, __NR_lgetxattr, __NR_listxattr, __NR_llistxattr};

/* Always refused, because each could weaken the sandbox. */
static const int blocked[] = {__NR_io_uring_setup, __NR_mount, __NR_umount2, __NR_pivot_root,
                              __NR_unshare, __NR_setns, __NR_bpf, __NR_keyctl,
                              __NR_add_key, __NR_request_key, __NR_perf_event_open,
                              __NR_userfaultfd, __NR_open_tree, __NR_move_mount, __NR_fsopen,
                              __NR_ptrace /* last: -p drops it */};

static _Atomic long refused_blocked;
static long traced, refused, threads_seen;
static int spin_us, network, allow_ptrace;

static void landlock(char **ro, int nro, char **rw, int nrw) {
    int abi = (int)syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 3)
        DIE("Landlock ABI %d is too old", abi);
    const uint64_t rd = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE |
                        LANDLOCK_ACCESS_FS_READ_DIR;
    const uint64_t all = (LANDLOCK_ACCESS_FS_TRUNCATE << 1) - 1;
    struct landlock_ruleset_attr attr = {.handled_access_fs = all};
#ifdef LANDLOCK_ACCESS_NET_CONNECT_TCP
    if (abi >= 4 && !network)
        attr.handled_access_net = LANDLOCK_ACCESS_NET_CONNECT_TCP | LANDLOCK_ACCESS_NET_BIND_TCP;
#endif
    int rs = (int)syscall(__NR_landlock_create_ruleset, &attr, sizeof attr, 0);
    if (rs < 0)
        DIE("landlock_create_ruleset");
    for (int i = 0; i < nro + nrw; i++) {
        const char *p = i < nro ? ro[i] : rw[i - nro];
        struct landlock_path_beneath_attr b = {.allowed_access = i < nro ? rd : all,
                                               .parent_fd = open(p, O_PATH | O_CLOEXEC)};
        if (b.parent_fd < 0)
            DIE("%s", p);
        struct stat sb;
        if (fstat(b.parent_fd, &sb) == 0 && !S_ISDIR(sb.st_mode))
            b.allowed_access &= LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                                LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE;
        if (syscall(__NR_landlock_add_rule, rs, LANDLOCK_RULE_PATH_BENEATH, &b, 0) != 0)
            DIE("rule for %s", p);
        close(b.parent_fd);
    }
    /* From ABI 7 the kernel can log refusals and their total. By default it stops
     * at the next exec; this flag (LOG_NEW_EXEC_ON) makes it carry on. */
    const unsigned log = abi >= 7 ? 1u << 1 : 0;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || syscall(__NR_landlock_restrict_self, rs, log) != 0)
        DIE("landlock_restrict_self");
    close(rs);
}

static int install(struct sock_filter *f, size_t n, unsigned flags) {
    struct sock_fprog prog = {.len = (unsigned short)n, .filter = f};
    int r = (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
    if (r < 0)
        DIE("seccomp");
    return r;
}

/* Every call in the list gets `action`; all others are allowed. */
static size_t build(struct sock_filter *f, const int *const *lists, const size_t *lens, int n_lists,
                    uint32_t action) {
    size_t n = 0;
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ARCH, 1, 0);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
#ifdef __x86_64__ /* the x32 numbers would be a way round the list */
    f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
#endif
    for (int l = 0; l < n_lists; l++)
        for (size_t i = 0; i < lens[l]; i++) {
            f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)lists[l][i], 0, 1);
            f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, action);
        }
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    return n;
}

static void send_fd(int sock, int fd) {
    char c = 0, buf[CMSG_SPACE(sizeof fd)] = {0};
    struct iovec io = {&c, 1};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    *h = (struct cmsghdr){.cmsg_len = CMSG_LEN(sizeof fd), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS};
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    if (sendmsg(sock, &m, 0) != 1)
        DIE("sendmsg");
}

static int receive_fd(int sock) {
    int fd = -1;
    char c, buf[CMSG_SPACE(sizeof fd)];
    struct iovec io = {&c, 1};
    struct msghdr m = {.msg_iov = &io, .msg_iovlen = 1, .msg_control = buf, .msg_controllen = sizeof buf};
    if (recvmsg(sock, &m, MSG_CMSG_CLOEXEC) == 1 && CMSG_FIRSTHDR(&m))
        memcpy(&fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof fd);
    return fd;
}

/* The kernel never runs these calls: without an answer they stay blocked, and if
 * this process dies they fail. */
static void *answer(void *arg) {
    int fd = *(int *)arg;
    for (;;) {
        struct seccomp_notif q = {0};
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &q) != 0) {
            if (errno == EINTR || errno == ENOENT)
                continue;
            return NULL;
        }
        struct seccomp_notif_resp a = {.id = q.id, .error = -EPERM};
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &a) == 0)
            refused_blocked++;
    }
}

static void on_result(pid_t tid) {
    struct ptrace_syscall_info s;
    if (ptrace(PTRACE_GET_SYSCALL_INFO, tid, sizeof s, &s) <= 0 || s.op != PTRACE_SYSCALL_INFO_EXIT)
        return; /* killed meanwhile */
    long e = -(long)s.exit.rval;
    refused += s.exit.is_error && (e == EACCES || e == EPERM || e == EROFS);
}

static long now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000L + t.tv_nsec;
}

/* Sleeping and being woken costs more than the work itself, and the next event is
 * usually a few microseconds away. So look for it briefly before sleeping. */
static pid_t next_event(int *ws) {
    if (spin_us) {
        long end = now_ns() + spin_us * 1000L;
        do {
            pid_t tid = waitpid(-1, ws, __WALL | WNOHANG);
            if (tid)
                return tid;
        } while (now_ns() < end);
    }
    return waitpid(-1, ws, __WALL);
}

/* Returns the command's exit code. */
static int trace(pid_t first) {
    int code = 125, ws;
    pid_t tid;
    while ((tid = next_event(&ws)) > 0 || errno == EINTR) {
        if (tid <= 0)
            continue;
        if (!WIFSTOPPED(ws)) {
            if (tid == first)
                code = WIFSIGNALED(ws) ? 128 + WTERMSIG(ws) : WEXITSTATUS(ws);
            continue;
        }
        int sig = WSTOPSIG(ws), event = ws >> 16, how = PTRACE_CONT;
        if (event == PTRACE_EVENT_SECCOMP) {
            traced++;
            how = PTRACE_SYSCALL; /* stop again when the result is known */
            sig = 0;
        } else if (sig == (SIGTRAP | 0x80)) {
            on_result(tid);
            sig = 0;
        } else if (event == PTRACE_EVENT_STOP) {
            /* A real stop (Ctrl-Z) must last; a new thread or a SIGCONT must not. */
            if (sig == SIGSTOP || sig == SIGTSTP || sig == SIGTTIN || sig == SIGTTOU)
                how = PTRACE_LISTEN;
            else
                threads_seen++;
            sig = 0;
        } else if (event) {
            sig = 0;
        }
        ptrace(how, tid, 0, (long)sig); /* fails only if the thread was killed */
    }
    return code;
}

int main(int argc, char **argv) {
    enum mode mode = COUNT;
    char *ro[64], *rw[64];
    const char *out = NULL;
    int nro = 0, nrw = 0, o;
    while ((o = getopt(argc, argv, "+m:r:w:o:s:np")) != -1) {
        if (o == 'm')
            mode = !strcmp(optarg, "bare") ? BARE : !strcmp(optarg, "confine") ? CONFINE
                 : !strcmp(optarg, "count-stat") ? COUNT_STAT : COUNT;
        else if (o == 'r' && nro < 64)
            ro[nro++] = optarg;
        else if (o == 'w' && nrw < 64)
            rw[nrw++] = optarg;
        else if (o == 'n')
            network = 1;
        else if (o == 'p')
            allow_ptrace = 1;
        else if (o == 's')
            spin_us = atoi(optarg);
        else if (o == 'o')
            out = optarg;
        else
            return 64;
    }
    if (optind >= argc)
        return 64;
    int s[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, s) != 0)
        DIE("socketpair");
    pid_t pid = fork();
    if (pid == 0) {
        if (mode != BARE)
            landlock(ro, nro, rw, nrw);
        struct sock_filter f[2 * (N(core) + N(stats) + N(blocked)) + 16];
        if (mode != BARE) {
            size_t n = build(f, (const int *const[]){blocked}, (const size_t[]){N(blocked) - (size_t)allow_ptrace}, 1,
                             SECCOMP_RET_USER_NOTIF);
            send_fd(s[1], install(f, n, SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                                 /* else a signal can make an answered call run
                                                  * again, and be counted twice */
                                                 SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV));
        }
        char c;
        if (read(s[1], &c, 1) != 1) /* wait to be traced */
            _exit(125);
        if (mode >= COUNT) {
            size_t n = build(f, (const int *const[]){core, stats}, (const size_t[]){N(core), N(stats)},
                             mode == COUNT_STAT ? 2 : 1, SECCOMP_RET_TRACE);
            install(f, n, 0);
        }
        execvp(argv[optind], argv + optind);
        DIE("%s", argv[optind]);
    }
    close(s[1]);
    int listener = -1;
    pthread_t t;
    if (mode != BARE) {
        if ((listener = receive_fd(s[0])) < 0)
            return 125;
        pthread_create(&t, NULL, answer, &listener);
    }
    if (mode >= COUNT &&
        ptrace(PTRACE_SEIZE, pid, 0,
               PTRACE_O_TRACESECCOMP | PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK |
                   PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL) != 0)
        DIE("ptrace");
    if (write(s[0], "", 1) != 1)
        return 125;
    int code = trace(pid);
    if (out) {
        FILE *f = fopen(out, "w");
        if (!f)
            DIE("%s", out);
        fprintf(f, "{\"traced\": %ld, \"refused\": %ld, \"blocked\": %ld, \"threads\": %ld}\n", traced, refused,
                (long)refused_blocked, threads_seen);
        fclose(f);
    }
    return code;
}
