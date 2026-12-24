/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif

static bool random_from_device(uint8_t *out, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    while (n > 0) {
        ssize_t r = read(fd, out, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            close(fd);
            return false;
        }
        out += r;
        n -= (size_t)r;
    }
    close(fd);
    return true;
}

/* arc4random is deliberately not used: it is missing from glibc 2.35. */
void st_random(uint8_t *out, size_t n) {
#ifdef __linux__
    while (n > 0) {
        ssize_t r = getrandom(out, n, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        out += r;
        n -= (size_t)r;
    }
#endif
    if (n > 0 && !random_from_device(out, n)) {
        fputs("stanch: no secure source of randomness is available\n", stderr);
        exit(ST_EXIT_INTERNAL);
    }
}
