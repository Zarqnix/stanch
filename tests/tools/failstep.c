/* SPDX-License-Identifier: Apache-2.0 */
/* failstep <n> <file> <command...>: runs a command and makes its n-th system call
 * that sets up a sandbox fail. Writes to the file which call that was, or "none"
 * if there were fewer. A test tool: never installed. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static const struct {
    int number;
    const char *name;
} calls[] = {{SYS_unshare, "unshare"},
             {SYS_mount, "mount"},
             {SYS_umount2, "umount2"},
             {SYS_pivot_root, "pivot_root"},
             {428, "open_tree"},
             {429, "move_mount"},
             {437, "openat2"},
             {442, "mount_setattr"},
             {444, "landlock_create_ruleset"},
             {445, "landlock_add_rule"},
             {446, "landlock_restrict_self"},
             {SYS_seccomp, "seccomp"},
             {SYS_capset, "capset"},
             {SYS_prctl, "prctl"},
             {SYS_memfd_create, "memfd_create"},
             {SYS_mkdirat, "mkdirat"},
             {SYS_symlinkat, "symlinkat"},
             {SYS_fchdir, "fchdir"}};
#define N (sizeof calls / sizeof *calls)

static void die(const char *what) {
    perror(what);
    exit(125);
}

int main(int argc, char **argv) {
    if (argc < 4)
        return 125;
    const long wanted = atol(argv[1]);
    int sock[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sock) != 0)
        die("socketpair");
    pid_t pid = fork();
    if (pid == 0) {
        struct sock_filter f[2 * N + 2];
        size_t n = 0;
        f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                                              offsetof(struct seccomp_data, nr));
        for (size_t i = 0; i < N; i++) {
            f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                                  (unsigned)calls[i].number, 0, 1);
            f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
        }
        f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
        struct sock_fprog p = {.len = (unsigned short)n, .filter = f};
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
            die("prctl");
        int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
                              SECCOMP_FILTER_FLAG_NEW_LISTENER, &p);
        char c;
        if (fd < 0 || write(sock[1], &fd, sizeof fd) != sizeof fd || read(sock[1], &c, 1) != 1)
            die("seccomp");
        execvp(argv[3], argv + 3);
        die(argv[3]);
    }
    int theirs = -1;
    if (read(sock[0], &theirs, sizeof theirs) != sizeof theirs)
        return 125;
    int pidfd = (int)syscall(434 /* pidfd_open */, pid, 0);
    int fd = (int)syscall(438 /* pidfd_getfd */, pidfd, theirs, 0);
    if (fd < 0 || write(sock[0], "", 1) != 1)
        die("pidfd_getfd");
    long seen = 0;
    const char *failed = "none";
    for (;;) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        if (poll(&p, 1, -1) < 0 && errno == EINTR)
            continue;
        if (!(p.revents & POLLIN))
            break; /* nobody is left */
        struct seccomp_notif q;
        memset(&q, 0, sizeof q);
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, &q) != 0)
            continue;
        struct seccomp_notif_resp a = {.id = q.id, .flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE};
        if (++seen == wanted) {
            a = (struct seccomp_notif_resp){.id = q.id, .error = -EIO};
            for (size_t i = 0; i < N; i++)
                if (calls[i].number == q.data.nr)
                    failed = calls[i].name;
        }
        ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, &a);
    }
    FILE *out = fopen(argv[2], "w");
    if (!out)
        die(argv[2]);
    fprintf(out, "%s\n", failed);
    fclose(out);
    int ws = 0;
    while (waitpid(pid, &ws, 0) < 0 && errno == EINTR)
        ;
    return WIFSIGNALED(ws) ? 128 + WTERMSIG(ws) : WEXITSTATUS(ws);
}
