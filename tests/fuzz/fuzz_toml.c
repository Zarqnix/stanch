/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/policy.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n);

/* No accepted policy may ever expose a protected path. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    st_err err;
    st_policy p;
    st_policy_init(&p, true);
    if (st_policy_apply_toml(&p, (const char *)data, n, "/h", &err) && st_policy_finish(&p, &err)) {
        for (size_t i = 0; i < p.read.n; i++)
            if (strncmp(p.read.v[i], "/h/.ssh/", 8) == 0 || strcmp(p.read.v[i], "/h/.ssh") == 0 ||
                strcmp(p.read.v[i], "/h") == 0 || strstr(p.read.v[i], "/../"))
                abort();
        char hash[65];
        st_policy_hash(&p, "/w", "/h", hash);
    }
    st_policy_free(&p);
    return 0;
}
