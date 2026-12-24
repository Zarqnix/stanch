/* SPDX-License-Identifier: Apache-2.0 */
/* Prototype: causes a known number of refusals. Prints how many it saw itself.
 *
 *   burst <kind> <n> <workers> <file that cannot be read>
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static _Atomic long *seen; /* shared by every process */
static const char *target, *self;
static long each;

static void note(long r) {
    if (r < 0 && (errno == EACCES || errno == EPERM || errno == EROFS))
        ++*seen;
}

static void one(long i, int kinds) {
    char other[4200];
    snprintf(other, sizeof other, "%s.new", target);
    switch (kinds ? i % 7 : 0) {
    case 0: note(open(target, O_RDONLY)); break;
    case 1: note(mkdir(other, 0700)); break;
    case 2: note(unlink(target)); break;
    case 3: note(open(other, O_WRONLY | O_CREAT, 0600)); break;
    case 4: note(syscall(SYS_execve, target, NULL, NULL)); break;
    case 5: note(syscall(SYS_io_uring_setup, 1, NULL)); break;
    case 6: note(syscall(SYS_mount, "a", "/", "tmpfs", 0, NULL)); break;
    }
    /* None of these is a refusal. */
    int fd = open("/dev/null", O_RDONLY);
    close(fd);
    (void)!access("/nonexistent", F_OK);
    (void)!open("/nonexistent/file", O_RDONLY);
}

static void *same(void *a) {
    for (long i = 0; i < each; i++) one(i, 0);
    return a;
}
static void *mixed(void *a) {
    for (long i = 0; i < each; i++) one(i, 1);
    return a;
}
static void on_alarm(int s) { (void)s; }
static void *exec_self(void *a) {
    /* exec from a thread that is not the first: its ID changes and the others vanish */
    char n[32];
    snprintf(n, sizeof n, "%ld", each);
    same(NULL);
    execl(self, self, "resume", n, "1", target, (char *)a);
    return NULL;
}
static void *spin(void *a) {
    for (;;) one(0, 0);
    return a;
}

int main(int argc, char **argv) {
    if (argc != 5) return 64;
    const char *kind = argv[1];
    int workers = atoi(argv[3]);
    self = argv[0], target = argv[4], each = atol(argv[2]) / (workers ? workers : 1);
    const char *shared = getenv("BURST_SHARED");
    int fd = open(shared, O_RDWR | O_CREAT, 0600);
    if (fd < 0 || ftruncate(fd, 64) != 0) return 65;
    seen = mmap(NULL, 64, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    pthread_t t[64];
    if (!strcmp(kind, "same") || !strcmp(kind, "mixed")) {
        !strcmp(kind, "same") ? same(NULL) : mixed(NULL);
    } else if (!strcmp(kind, "threads")) {
        for (int i = 0; i < workers; i++) pthread_create(&t[i], NULL, mixed, NULL);
        for (int i = 0; i < workers; i++) pthread_join(t[i], NULL);
    } else if (!strcmp(kind, "forks")) {
        for (int i = 0; i < workers; i++)
            if (fork() == 0) { mixed(NULL); _exit(0); }
        while (wait(NULL) > 0) {}
    } else if (!strcmp(kind, "tiny")) { /* one process for each refusal */
        for (long i = 0; i < each; i++) {
            pid_t p = i % 2 ? fork() : vfork();
            if (p == 0) { note(open(target, O_RDONLY)); _exit(0); }
            waitpid(p, NULL, 0);
        }
    } else if (!strcmp(kind, "signals")) { /* interrupted a few thousand times a second */
        struct sigaction sa = {.sa_handler = on_alarm, .sa_flags = SA_RESTART};
        sigaction(SIGALRM, &sa, NULL);
        struct itimerval iv = {{0, 300}, {0, 300}};
        setitimer(ITIMER_REAL, &iv, NULL);
        mixed(NULL);
        iv = (struct itimerval){0};
        setitimer(ITIMER_REAL, &iv, NULL);
    } else if (!strcmp(kind, "stops")) { /* stopped and continued, as by Ctrl-Z and fg */
        pid_t p = fork();
        if (p == 0) { mixed(NULL); _exit(0); }
        for (int i = 0; i < 40; i++) {
            usleep(2000);
            kill(p, SIGSTOP);
            usleep(1000);
            kill(p, SIGCONT);
        }
        waitpid(p, NULL, 0);
    } else if (!strcmp(kind, "exec")) {
        pthread_create(&t[0], NULL, same, NULL);
        pthread_join(t[0], NULL);
        pthread_create(&t[1], NULL, exec_self, NULL);
        pause();
    } else if (!strcmp(kind, "resume")) {
        same(NULL);
    } else if (!strcmp(kind, "killed")) { /* killed in the middle: may differ by one per thread */
        pid_t p = fork();
        if (p == 0) {
            for (int i = 0; i < workers; i++) pthread_create(&t[i], NULL, spin, NULL);
            pause();
        }
        usleep(200000);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    } else return 64;
    return 0;
}
