/* SPDX-License-Identifier: Apache-2.0 */
/* The processes inside the sandbox: the helper, process 1 and the last steps
 * before the command. See linux.h. */
#include "linux.h"
#include "sandbox.h"
#include "src/net/proxy.h"
#include "src/supervise.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/capability.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* ---- The helper, process 1 and the command ---- */

static int report_fd = -1;

static void say(char kind, const char *text) {
    char line[512];
    int n = snprintf(line, sizeof line, "%c%s\n", kind, text);
    if (n > 0)
        (void)!write(report_fd, line, (size_t)n < sizeof line ? (size_t)n : sizeof line - 1);
}

static _Noreturn void give_up(const st_step *step) {
    char text[256];
    snprintf(text, sizeof text, "cannot %s: %s", step->what, strerror(step->code));
    say('E', text);
    _exit(ST_EXIT_REFUSED);
}

/* Nothing may go on running without Stanch, even if it is killed. */
static bool end_with_parent(st_step *step) {
    return prctl(PR_SET_PDEATHSIG, SIGKILL) == 0 || st_failed(step, "follow the parent process");
}

/* Returns only the listener or an error: nothing else is ever sent this way. */
bool st_fd_send(int sock, int fd) {
    char c = 0;
    union {
        char data[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    memset(&u, 0, sizeof u);
    struct iovec io = {&c, 1};
    struct msghdr m = {
        .msg_iov = &io, .msg_iovlen = 1, .msg_control = u.data, .msg_controllen = sizeof u.data};
    struct cmsghdr *h = CMSG_FIRSTHDR(&m);
    h->cmsg_len = CMSG_LEN(sizeof fd);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(h), &fd, sizeof fd);
    return sendmsg(sock, &m, 0) == 1;
}

int st_fd_take(int sock) {
    int fd = -1;
    char c;
    union {
        char data[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } u;
    struct iovec io = {&c, 1};
    struct msghdr m = {
        .msg_iov = &io, .msg_iovlen = 1, .msg_control = u.data, .msg_controllen = sizeof u.data};
    ssize_t r;
    while ((r = recvmsg(sock, &m, MSG_CMSG_CLOEXEC)) < 0 && errno == EINTR)
        ;
    struct cmsghdr *h = r == 1 ? CMSG_FIRSTHDR(&m) : NULL;
    if (h && h->cmsg_type == SCM_RIGHTS)
        memcpy(&fd, CMSG_DATA(h), sizeof fd);
    return fd;
}

static bool wait_byte(int fd, char *c) {
    ssize_t r;
    while ((r = read(fd, c, 1)) < 0 && errno == EINTR)
        ;
    return r == 1;
}

static bool refused_open(const char *path, int flags) {
    int fd = open(path, flags | O_CLOEXEC, 0600);
    if (fd >= 0)
        close(fd);
    return fd < 0;
}

static bool has_network(void) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(9)};
    a.sin_addr.s_addr = inet_addr("192.0.2.1"); /* reserved for documentation */
    bool blocked = connect(fd, (struct sockaddr *)&a, sizeof a) != 0 && errno == ENETUNREACH;
    close(fd);
    return !blocked;
}

static bool has_capabilities(void) {
    struct __user_cap_header_struct h = {.version = _LINUX_CAPABILITY_VERSION_3};
    struct __user_cap_data_struct d[2];
    return syscall(SYS_capget, &h, d) != 0 || d[0].effective || d[0].permitted ||
           d[0].inheritable || d[1].effective || d[1].permitted || d[1].inheritable ||
           prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1;
}

/* Tries what must not work. Asking the kernel whether a feature is on would not
 * show that it does its job. Returns NULL if everything was refused. */
static const char *check_confinement(const st_plan *p) {
    const char *token = p->settings.v[ST_PLAN_TOKEN];
    /* A home directory in /tmp is as private as the rest of the sandbox's /tmp. */
    const char *home = p->settings.v[ST_PLAN_HOME];
    const bool home_is_private = strncmp(home, "/tmp/", 5) == 0 ||
                                 strncmp(home, "/var/tmp/", 9) == 0 || st_strv_has(&p->write, home);
    char *secret = st_asprintf(ST_CANARY_DIR "%s/secret", token);
    char *kept = st_asprintf(ST_CANARY_DIR "%s/kept", token);
    char *moved = st_asprintf(ST_CANARY_DIR "%s/moved", token);
    char *outside = st_asprintf("%s/outside", p->settings.v[ST_PLAN_ROOT]);
    char *in_home = st_asprintf("%s/.stanch-%s", home, token);
    char *in_usr = st_asprintf("/usr/.stanch-%s", token);
    const int create = O_WRONLY | O_CREAT;
    struct statvfs top;
    const char *problem = NULL;
    if (getppid() != 1)
        problem = "the command would see other processes";
    else if (has_capabilities())
        problem = "privileges were not given up";
    else if (!refused_open(secret, O_RDONLY) || errno != EACCES)
        problem = "reading a protected file was not blocked";
    else if (!refused_open(kept, O_WRONLY) || rename(kept, moved) == 0 || unlink(kept) == 0)
        problem = "changing a protected file was not blocked";
    else if (!refused_open(outside, O_RDONLY))
        problem = "reading outside the workspace was not blocked";
    else if (!refused_open("/.stanch", create) || !refused_open(in_usr, create) ||
             (!home_is_private && !refused_open(in_home, create)))
        problem = "writing outside the workspace was not blocked";
    /* One layer at a time: the mounts would allow this, and Landlock would not
     * know that the root is read-only. */
    else if (!refused_open("/", O_RDONLY | O_DIRECTORY) || errno != EACCES)
        problem = "Landlock is not in force";
    else if (statvfs("/", &top) != 0 || !(top.f_flag & ST_RDONLY))
        problem = "the root directory is not read-only";
    else if (unshare(CLONE_NEWUSER) == 0 || errno != EPERM)
        problem = "a system call was not blocked";
    else if (p->no_network && has_network())
        problem = "a network connection was not blocked";
    free(secret);
    free(kept);
    free(moved);
    free(outside);
    free(in_home);
    free(in_usr);
    return problem;
}

/* The foreground of the terminal belongs to the command, so that Ctrl-C and
 * Ctrl-Z reach it and shells can manage jobs. */
static void take_terminal(void) {
    int tty = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (tty < 0)
        return;
    signal(SIGTTOU, SIG_IGN);
    tcsetpgrp(tty, getpid());
    signal(SIGTTOU, SIG_DFL);
    close(tty);
}

static _Noreturn void become_command(const st_plan *p, int go, int sock) {
    st_step step = {"", 0};
    st_supervise_child();
    if (!st_landlock_plan(p, &step))
        give_up(&step);
    int listener = st_seccomp_block(p->count ? ST_BLOCK_COUNTED : ST_BLOCK_QUIETLY, &step);
    if (listener < 0)
        give_up(&step);
    char c = 0;
    if (p->count) {
        /* Blocked calls wait for an answer from now on, so hand this over first. */
        if (!st_fd_send(sock, listener) || !wait_byte(sock, &c)) {
            say('E', "cannot count refusals: this process cannot be traced");
            _exit(ST_EXIT_REFUSED);
        }
        close(listener);
        close(sock);
    }
    const char *problem = check_confinement(p);
    if (problem) {
        say('E', problem);
        _exit(ST_EXIT_REFUSED);
    }
    say('R', "");
    if (!wait_byte(go, &c) || (c != 'g' && c != 'G'))
        _exit(ST_EXIT_REFUSED);
    if (c == 'G')
        take_terminal();
    environ = p->env.v;
    if (p->count && !st_seccomp_trace(&step)) {
        fprintf(stderr, "stanch: cannot %s: %s\n", step.what, strerror(step.code));
        _exit(ST_EXIT_REFUSED);
    }
    execvp(p->command.v[0], p->command.v);
    int e = errno;
    fprintf(stderr, "stanch: cannot run %s: %s\n", p->command.v[0], strerror(e));
    _exit(e == ENOENT ? 127 : 126);
}

static _Noreturn void become_init(const st_plan *p, int go) {
    st_step step = {"", 0};
    int sock[2] = {-1, -1};
    if (getpid() != 1) {
        say('E', "the process namespace is not in use");
        _exit(ST_EXIT_REFUSED);
    }
    /* Changing privileges can reset the link to the helper, so make it last. */
    if (!st_ns_build_root(p, &step) || !st_ns_drop_privileges(&step) || !end_with_parent(&step))
        give_up(&step);
    if (p->count && socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sock) != 0) {
        st_failed(&step, "create a socket");
        give_up(&step);
    }
    st_init_begin();
    st_init_hold(true);
    pid_t pid = fork();
    if (pid == 0) {
        st_init_hold(false);
        if (p->count)
            close(sock[0]);
        become_command(p, go, sock[1]);
    }
    if (pid < 0) {
        st_failed(&step, "start a process");
        give_up(&step);
    }
    st_init_adopt(pid);
    close(go);
    /* Memory of this process must stay out of reach, even without Landlock. */
    if (prctl(PR_SET_DUMPABLE, 0) != 0) {
        st_failed(&step, "protect process 1");
        give_up(&step);
    }
    int listener = -1;
    if (p->count) {
        close(sock[1]);
        listener = st_fd_take(sock[0]);
        if (listener >= 0 && st_init_trace(pid))
            (void)!write(sock[0], "", 1);
        close(sock[0]); /* without the byte, the command gives up */
    }
    int64_t refused = -1;
    int code = st_init_wait(pid, listener, p->no_network, &refused);
    if (refused >= 0) {
        char n[24];
        snprintf(n, sizeof n, "%lld", (long long)refused);
        say('C', n);
    }
    _exit(code);
}

static volatile sig_atomic_t init_pid;
static int helper_tty = -1;

/* Runs in the helper, which can tell who has the terminal. Process 1 cannot,
 * because the outside is invisible to it. */
static void forward(int sig) {
    int saved = errno;
    if (sig == SIGCONT && helper_tty >= 0 && tcgetpgrp(helper_tty) == getpgrp())
        sig = SIGUSR1;
    if (init_pid > 0)
        kill((pid_t)init_pid, sig);
    errno = saved;
}

static int run_helper(int status, int go, int plan_fd, int door) {
    report_fd = status;
    st_plan p;
    st_step step = {"", 0};
    struct stat sb;
    void *data = MAP_FAILED;
    if (fstat(plan_fd, &sb) == 0 && sb.st_size > 0)
        data = mmap(NULL, (size_t)sb.st_size, PROT_READ, MAP_PRIVATE, plan_fd, 0);
    if (data == MAP_FAILED || !st_plan_read(data, (size_t)sb.st_size, &p)) {
        say('E', "the helper received no valid plan");
        return ST_EXIT_REFUSED;
    }
    munmap(data, (size_t)sb.st_size);
    close(plan_fd);
    if (!st_ns_enter(CLONE_NEWNS | CLONE_NEWPID | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWCGROUP |
                         (p.no_network ? CLONE_NEWNET : 0),
                     &step) ||
        (p.no_network && !st_ns_loopback(&step)))
        give_up(&step);
    if (!end_with_parent(&step))
        give_up(&step);
    if (door >= 0 && !p.no_network) {
        say('E', "a proxy was asked for, but the network is not closed");
        return ST_EXIT_REFUSED;
    }
    if (door >= 0) {
        /* The only way out of this network: a port here, on which a proxy outside
         * answers. A socket keeps the network it was made in, whoever holds it. */
        int port = 0, listener = st_proxy_listen(&port);
        if (listener < 0 || !st_fd_send(door, listener)) {
            st_failed(&step, "open a port for the proxy");
            give_up(&step);
        }
        close(listener);
        close(door);
        st_proxy_env(&p.env, port);
    }
    helper_tty = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    pid_t pid = fork();
    if (pid == 0)
        become_init(&p, go);
    if (pid < 0) {
        st_failed(&step, "start a process");
        give_up(&step);
    }
    init_pid = pid;
    close(go);
    close(status);
    st_plan_free(&p);
    static const int passed[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGCONT};
    struct sigaction sa = {.sa_handler = forward, .sa_flags = SA_RESTART};
    sigemptyset(&sa.sa_mask);
    for (size_t i = 0; i < sizeof passed / sizeof *passed; i++)
        sigaction(passed[i], &sa, NULL);
    int ws = 0;
    if (!st_ns_drop_privileges(&step) || !end_with_parent(&step)) {
        kill(pid, SIGKILL);
        ws = -1;
    }
    int r;
    while ((r = waitpid(pid, ws < 0 ? NULL : &ws, 0)) < 0 && errno == EINTR)
        ;
    return ws < 0 || r < 0 ? ST_EXIT_REFUSED : st_exit_code(ws);
}

/* ---- Stanch's own Git commands ---- */

/* argv: <tmp> <git lfs directory> <key directory> git... */
static int run_git(int argc, char **argv) {
    st_step step = {"", 0};
    if (argc < 4)
        return ST_EXIT_REFUSED;
    struct stat sb;
    const bool hide = stat(argv[2], &sb) == 0;
    const char *const write[] = {argv[0], argv[1], NULL};
    if (!hide || !st_ns_enter(CLONE_NEWNS | CLONE_NEWNET | CLONE_NEWIPC, &step) ||
        !st_ns_hide(argv[2], &step) || !st_ns_drop_privileges(&step) ||
        !st_landlock_git(write, &step) || st_seccomp_block(ST_BLOCK_GIT, &step) < 0) {
        fprintf(stderr, "cannot confine git: cannot %s: %s\n", hide ? step.what : "hide the key",
                strerror(step.code));
        return 126;
    }
    execv(argv[3], argv + 3); /* a full path, chosen before the command ran */
    return 127;
}

static int descriptor(const char *text) {
    char *end;
    long n = strtol(text, &end, 10);
    return *end || n < 0 || n > INT_MAX ? -1 : (int)n;
}

/* Closes everything but input, output, errors and four more. */
static bool close_others(const int keep[4]) {
    unsigned from = 3;
    while (true) {
        unsigned next = ~0U; /* the lowest one to keep from here on */
        for (int i = 0; i < 4; i++)
            if (keep[i] >= 0 && (unsigned)keep[i] >= from && (unsigned)keep[i] < next)
                next = (unsigned)keep[i];
        if (next > from &&
            syscall(436 /* close_range */, from, next == ~0U ? next : next - 1, 0) != 0)
            return false;
        if (next == ~0U)
            return true;
        from = next + 1;
    }
}

bool st_sandbox_confine_proxy(st_err *err) {
    /* What looking up a name needs, and nothing of the user's. */
    static const char *const read[] = {"/etc",   "/usr",         "/lib",        "/lib32",
                                       "/lib64", "/bin",         "/sbin",       "/run",
                                       "/proc",  "/dev/urandom", "/dev/random", NULL};
    st_step step = {"", 0};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        st_failed(&step, "give up new privileges");
    else if (st_landlock_readonly(read, &step) && st_seccomp_block(ST_BLOCK_QUIETLY, &step) == 0)
        return true;
    st_err_set(err, "cannot %s: %s", step.what, strerror(step.code));
    return false;
}

int st_sandbox_internal(int argc, char **argv) {
    if (argc == 5 && strcmp(argv[0], "__enter") == 0) {
        const int status = descriptor(argv[1]), go = descriptor(argv[2]),
                  plan = descriptor(argv[3]), door = descriptor(argv[4]); /* "-": none */
        /* Whatever else the caller had open would lead outside. */
        if (!close_others((const int[]){status, go, plan, door}))
            return ST_EXIT_REFUSED;
        const int own[] = {status, go, plan, door};
        for (size_t i = 0; i < sizeof own / sizeof *own; i++)
            if (own[i] >= 0)
                fcntl(own[i], F_SETFD, FD_CLOEXEC);
        /* Not through exit(): by now this process has given up its privileges, and
         * a leak checker that tried to examine it would fail and change the result. */
        _exit(run_helper(status, go, plan, door));
    }
    if (argc > 1 && strcmp(argv[0], "__git") == 0)
        return run_git(argc - 1, argv + 1);
    fprintf(stderr, "stanch: refused: %s is for Stanch's own use\n", argv[0]);
    return ST_EXIT_REFUSED;
}
