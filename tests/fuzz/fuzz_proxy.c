/* SPDX-License-Identifier: Apache-2.0 */
/* Requests reach the proxy straight from the confined command. */
#include "src/net/proxy.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    st_connect_request q;
    memset(&q, 0xff, sizeof q);
    if (st_proxy_parse((const char *)data, size, &q) == ST_REQ_OK) {
        /* Whatever is accepted is a name that an allowlist could hold. */
        size_t n = strlen(q.host);
        if (n == 0 || n >= sizeof q.host || q.port < 1 || q.port > 65535 || q.used > size ||
            strspn(q.host, "abcdefghijklmnopqrstuvwxyz0123456789-.") != n)
            abort();
    }
    return 0;
}
