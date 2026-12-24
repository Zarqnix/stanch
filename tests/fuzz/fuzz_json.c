/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/json.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n);

/* Whatever parses must have a canonical form that is a fixed point. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    st_err err;
    st_json *a = st_json_parse((const char *)data, n, &err);
    if (!a)
        return 0;
    st_buf one = {0}, two = {0};
    st_jcs_write(a, NULL, &one);
    st_json *b = st_json_parse(one.p, one.len, &err);
    if (!b)
        abort();
    st_jcs_write(b, NULL, &two);
    if (one.len != two.len || memcmp(one.p, two.p, one.len) != 0)
        abort();
    st_buf_free(&one);
    st_buf_free(&two);
    st_json_free(a);
    st_json_free(b);
    return 0;
}
