/* SPDX-License-Identifier: Apache-2.0 */
/* Builds src/random.c again with a getrandom() that always fails, as on a
 * kernel without it, to prove that the /dev/urandom fallback works. */
#include "test.h"

#include <errno.h>
#include <sys/types.h>
#ifdef __linux__
#include <sys/random.h>
#endif

#ifdef __linux__
static int calls;

static ssize_t failing_getrandom(void *buf, size_t n, unsigned flags) {
    (void)buf, (void)n, (void)flags;
    calls++;
    errno = calls == 1 ? EINTR : ENOSYS;
    return -1;
}
#endif

void random_fallback(unsigned char *out, size_t n);

#define getrandom failing_getrandom
#define st_random random_fallback
#include "src/random.c"
#undef st_random
#undef getrandom

void test_random(void) {
    uint8_t a[64] = {0}, b[64] = {0};
    static const uint8_t zero[64] = {0};
    random_fallback(a, sizeof a);
    random_fallback(b, sizeof b);
#ifdef __linux__
    CHECK(calls == 3); /* one retry after EINTR, then one failure each */
#endif
    CHECK(memcmp(a, zero, sizeof a) != 0 && memcmp(a, b, sizeof a) != 0);
}
