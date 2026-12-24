/* SPDX-License-Identifier: Apache-2.0 */
/* Triggers a known number of sandbox refusals. Prints how many calls really
 * failed with EPERM, which is the true count to compare the log against.
 * usage: burst <same|distinct|write|mixed> <count> <processes> <path prefix> <pause>
 * The pause is in microseconds, between attempts. */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int attempt(const char *mode, const char *prefix, int id) {
    char path[1024];
    if (strcmp(mode, "same") == 0)
        snprintf(path, sizeof path, "%s", prefix);
    else
        snprintf(path, sizeof path, "%s.%d", prefix, id);
    int r;
    if (strcmp(mode, "write") == 0 || (strcmp(mode, "mixed") == 0 && id % 3 == 1))
        r = open(path, O_WRONLY | O_CREAT, 0600);
    else if (strcmp(mode, "mixed") == 0 && id % 3 == 2)
        r = unlink(path);
    else
        r = open(path, O_RDONLY);
    if (r >= 0)
        return -1;
    return errno == EPERM;
}

int main(int argc, char **argv) {
    if (argc != 6)
        return 64;
    int pause_us = atoi(argv[5]), count = atoi(argv[2]), procs = atoi(argv[3]), fd[2];
    if (count < 0 || procs < 1 || pipe(fd) != 0)
        return 64;
    for (int p = 0; p < procs; p++) {
        pid_t pid = fork();
        if (pid < 0)
            return 70;
        if (pid == 0) {
            int refused = 0;
            for (int i = p; i < count; i += procs) {
                int r = attempt(argv[1], argv[4], i);
                if (r < 0)
                    _exit(1);
                refused += r;
                if (pause_us > 0)
                    usleep((useconds_t)pause_us);
            }
            _exit(write(fd[1], &refused, sizeof refused) == sizeof refused ? 0 : 1);
        }
    }
    close(fd[1]);
    int total = 0, n = 0, reports = 0;
    while (read(fd[0], &n, sizeof n) == sizeof n) {
        total += n;
        reports++;
    }
    while (wait(NULL) > 0)
        ;
    printf("%d\n", total);
    return reports == procs ? 0 : 1;
}
