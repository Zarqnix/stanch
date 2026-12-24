/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/receipt.h"

#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) {
    st_err err;
    st_receipt r;
    if (st_receipt_verify((const char *)data, n, &r, &err))
        st_receipt_free(&r);
    /* The same input as DER: anything accepted must survive a round trip. */
    uint8_t sig[ST_SIG_LEN], again[ST_SIG_LEN], der[ST_DER_SIG_MAX];
    size_t len;
    if (st_sig_from_der(data, n, sig) &&
        (!st_sig_to_der(sig, der, &len) || !st_sig_from_der(der, len, again) ||
         memcmp(sig, again, sizeof sig) != 0))
        abort();
    return 0;
}
