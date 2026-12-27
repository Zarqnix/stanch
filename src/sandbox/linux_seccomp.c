/* SPDX-License-Identifier: Apache-2.0 */
#include "linux.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ARCH AUDIT_ARCH_AARCH64
#else
#error "Stanch supports x86_64 and arm64 on Linux"
#endif
#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the argument checks assume a little-endian processor"
#endif

#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV /* kernel 5.19 */
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif

/* Calls with the same number on every processor, which old headers lack. */
#define NR_CLONE3 435
#define NR_FCHMODAT2 452

/* Always refused. Each could change the view of the file system, reach the kernel
 * in ways that no other rule covers, or act outside the sandbox. */
static const int blocked[] = {SYS_mount,
                              SYS_umount2,
                              SYS_pivot_root,
                              SYS_chroot,
                              428 /* open_tree */,
                              429 /* move_mount */,
                              430 /* fsopen */,
                              431 /* fsconfig */,
                              432 /* fsmount */,
                              433 /* fspick */,
                              442 /* mount_setattr */,
                              467 /* open_tree_attr */,
                              SYS_setns,
                              425 /* io_uring_setup */,
                              426 /* io_uring_enter */,
                              427 /* io_uring_register */,
                              SYS_bpf,
                              SYS_perf_event_open,
                              SYS_userfaultfd,
                              SYS_add_key,
                              SYS_request_key,
                              SYS_keyctl,
                              SYS_open_by_handle_at,
                              SYS_kexec_load,
                              SYS_kexec_file_load,
                              SYS_init_module,
                              SYS_finit_module,
                              SYS_delete_module,
                              SYS_reboot,
                              SYS_swapon,
                              SYS_swapoff,
                              SYS_acct,
                              SYS_quotactl,
                              SYS_syslog,
                              SYS_settimeofday,
                              SYS_clock_settime,
                              SYS_adjtimex,
                              SYS_clock_adjtime};

/* Calls that open, create, change, delete, rename or run a file, or connect. The
 * kernel may refuse these because of a path, which no filter can see. Asking for a
 * file's details is left out: it is not refused by Landlock, and would double the
 * cost. */
static const int traced[] = {
#ifdef __x86_64__
    SYS_open,      SYS_creat,         SYS_unlink,       SYS_rename,    SYS_mkdir,
    SYS_rmdir,     SYS_link,          SYS_symlink,      SYS_mknod,     SYS_chmod,
    SYS_chown,     SYS_lchown,        SYS_utime,        SYS_utimes,    SYS_futimesat,
#endif
#ifdef SYS_renameat
    SYS_renameat,
#endif
    SYS_openat,    437 /* openat2 */, SYS_unlinkat,     SYS_renameat2, SYS_mkdirat,
    SYS_linkat,    SYS_symlinkat,     SYS_mknodat,      SYS_truncate,  SYS_ftruncate,
    SYS_fchmodat,  NR_FCHMODAT2,      SYS_fchownat,     SYS_utimensat, SYS_setxattr,
    SYS_lsetxattr, SYS_removexattr,   SYS_lremovexattr, SYS_chdir,     SYS_execve,
    SYS_execveat,  SYS_connect,       SYS_bind,         SYS_fchmod,    SYS_fchown,
    SYS_fsetxattr, SYS_fremovexattr,  SYS_sendmsg,      SYS_sendmmsg,  SYS_inotify_add_watch};

#define NEW_NAMESPACE 0x7E020080U /* every CLONE_NEW... flag */
#define UNTRACED 0x00800000U      /* CLONE_UNTRACED */

#define N(a) (sizeof(a) / sizeof *(a))
#define MAX_RULES 256
typedef struct {
    struct sock_filter f[MAX_RULES];
    unsigned short n;
} program;

static void add(program *p, unsigned code, unsigned jump_true, unsigned jump_false, uint32_t k) {
    if (p->n < MAX_RULES) /* the lists above are far shorter */
        p->f[p->n++] = (struct sock_filter){(unsigned short)code, (unsigned char)jump_true,
                                            (unsigned char)jump_false, k};
}
static void load(program *p, size_t offset) {
    add(p, BPF_LD | BPF_W | BPF_ABS, 0, 0, (uint32_t)offset);
}
static void result(program *p, uint32_t action) {
    add(p, BPF_RET | BPF_K, 0, 0, action);
}
static void load_number(program *p) {
    load(p, offsetof(struct seccomp_data, nr));
}
/* The lower half of an argument. The kernel ignores the rest of each one used here. */
static void load_argument(program *p, unsigned i) {
    load(p, offsetof(struct seccomp_data, args) + 8 * (size_t)i);
}
static void when_call(program *p, int number, uint32_t action) {
    add(p, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, (uint32_t)number);
    result(p, action);
}

/* 32-bit programs use other numbers, so they would get past every rule. So would the
 * x32 numbers. */
bool st_seccomp_is_foreign(const struct seccomp_data *d) {
#ifdef __x86_64__
    if (d->nr >= 0x40000000 || d->nr < 0)
        return true;
#endif
    return d->arch != ARCH;
}

/* The same in a filter. `foreign`: what to do with such calls. */
static void begin(program *p, uint32_t foreign) {
    load(p, offsetof(struct seccomp_data, arch));
    add(p, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, ARCH);
    result(p, foreign);
    load_number(p);
#ifdef __x86_64__
    add(p, BPF_JMP | BPF_JGE | BPF_K, 0, 1, 0x40000000);
    result(p, foreign);
#endif
}

static int install(program *p, unsigned long flags) {
    struct sock_fprog prog = {.len = p->n, .filter = p->f};
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
}

/* Refuses the call if its flags ask for a new namespace. */
static void when_flags(program *p, int number, uint32_t flags, uint32_t action) {
    add(p, BPF_JMP | BPF_JEQ | BPF_K, 0, 4, (uint32_t)number);
    load_argument(p, 0);
    add(p, BPF_JMP | BPF_JSET | BPF_K, 0, 1, flags);
    result(p, action);
    result(p, SECCOMP_RET_ALLOW);
}

int st_seccomp_block(st_block_mode mode, st_step *step) {
    const bool counted = mode == ST_BLOCK_COUNTED;
    const uint32_t refuse = counted ? SECCOMP_RET_USER_NOTIF : (SECCOMP_RET_ERRNO | EPERM);
    program p = {.n = 0};
    begin(&p, counted ? SECCOMP_RET_USER_NOTIF : (SECCOMP_RET_ERRNO | ENOSYS));
    /* Its flags are in memory, where no filter can see them. Programs fall back to
     * clone when it is missing. */
    when_call(&p, NR_CLONE3, SECCOMP_RET_ERRNO | ENOSYS);
    for (size_t i = 0; i < N(blocked); i++)
        when_call(&p, blocked[i], refuse);
    if (counted) /* there can be only one tracer */
        when_call(&p, SYS_ptrace, refuse);
    when_flags(&p, SYS_clone, counted ? NEW_NAMESPACE | UNTRACED : NEW_NAMESPACE, refuse);
    when_flags(&p, SYS_unshare, NEW_NAMESPACE, refuse);

    /* Ordinary sockets only. Others can reach a hypervisor or little-used drivers. */
    static const int families[] = {AF_UNIX, AF_INET, AF_INET6, AF_NETLINK};
    if (mode == ST_BLOCK_GIT) {
        when_call(&p, SYS_socket, refuse);
    } else {
        add(&p, BPF_JMP | BPF_JEQ | BPF_K, 0, 7, SYS_socket);
        load_argument(&p, 0);
        for (unsigned i = 0; i < N(families); i++)
            add(&p, BPF_JMP | BPF_JEQ | BPF_K, 4 - i, 0, (uint32_t)families[i]);
        result(&p, refuse);
        result(&p, SECCOMP_RET_ALLOW);
    }
    /* These type into the terminal, as if the user had. */
    add(&p, BPF_JMP | BPF_JEQ | BPF_K, 0, 5, SYS_ioctl);
    load_argument(&p, 1);
    add(&p, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, TIOCSTI);
    add(&p, BPF_JMP | BPF_JEQ | BPF_K, 0, 1, TIOCLINUX);
    result(&p, refuse);
    result(&p, SECCOMP_RET_ALLOW);
    result(&p, SECCOMP_RET_ALLOW);

    /* Without the second flag, a signal can make an answered call run again, and
     * be counted twice. */
    int r = install(&p, counted ? SECCOMP_FILTER_FLAG_NEW_LISTENER |
                                      SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
                                : 0);
    if (r < 0)
        st_failed(step, "filter system calls");
    return r;
}

bool st_seccomp_trace(st_step *step) {
    program p = {.n = 0};
    begin(&p, SECCOMP_RET_ALLOW); /* the other filter refuses and counts them */
    for (size_t i = 0; i < N(traced); i++)
        when_call(&p, traced[i], SECCOMP_RET_TRACE);
    /* sendto connects only if it is given an address. */
    add(&p, BPF_JMP | BPF_JEQ | BPF_K, 0, 5, SYS_sendto);
    load_argument(&p, 4);
    add(&p, BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0);
    load(&p, offsetof(struct seccomp_data, args) + 36); /* its upper half */
    add(&p, BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 0);
    result(&p, SECCOMP_RET_TRACE);
    result(&p, SECCOMP_RET_ALLOW);
    return install(&p, 0) == 0 || st_failed(step, "watch system calls");
}
