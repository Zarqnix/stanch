/* SPDX-License-Identifier: Apache-2.0 */
#include "src/sandbox/refusals.h"

#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n);

/* However the input is split, the result must be the same. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    const st_refusal_filter f = {.tag = "stanch-ab", .token = "canary-cd", .since = 5};
    st_refusal_reader r1 = {0}, r2 = {0};
    st_refusal_tally t1 = {0}, t2 = {0};
    const char *p = (const char *)data;
    size_t half = n ? data[0] % n : 0;
    st_refusal_feed(&r1, &t1, &f, p, n);
    st_refusal_feed(&r2, &t2, &f, p, half);
    st_refusal_feed(&r2, &t2, &f, p + half, n - half);
    if (t1.count != t2.count || t1.count < 0 || st_refusal_markers(&t1) != st_refusal_markers(&t2))
        abort();
    /* Reading everything again must add nothing. */
    const int64_t before = t1.count;
    st_refusal_feed(&r1, &t1, &f, "\n", 1);
    const int64_t once = t1.count;
    st_refusal_feed(&r1, &t1, &f, p, n);
    st_refusal_feed(&r1, &t1, &f, "\n", 1);
    if (once < before || t1.count != once)
        abort();
    st_refusal_reader_free(&r1);
    st_refusal_reader_free(&r2);
    return 0;
}
