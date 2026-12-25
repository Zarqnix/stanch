/* SPDX-License-Identifier: Apache-2.0 */
/* The plan crosses from Stanch to its helper. A damaged one must be refused. */
#include "src/sandbox/linux.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    st_plan p;
    if (st_plan_read((const char *)data, size, &p)) {
        st_buf again = {0};
        st_plan_write(&p, &again);
        /* Whatever is accepted says the same when written out again. */
        if (again.len != size || memcmp(again.p, data, size) != 0)
            abort();
        st_buf_free(&again);
        st_plan_free(&p);
    }
    return 0;
}
