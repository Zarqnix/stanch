/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/receipt.h"

#include <stdlib.h>
#include <string.h>

/* Hashes make a loop infeasible, but a hostile archive could still be long. */
#define MAX_CHAIN 100000

bool st_key_allowed(const st_strv *allowed, const char *key_id) {
    return !allowed || allowed->n == 0 || st_strv_has(allowed, key_id);
}

bool st_archive_load(const st_archive *a, const char *hash, st_receipt *out, st_err *err) {
    *out = (st_receipt){0};
    for (size_t i = 0; i < sizeof a->dirs / sizeof *a->dirs && a->dirs[i]; i++) {
        char *path = st_asprintf("%s/%s.json", a->dirs[i], hash);
        st_buf bytes = {0};
        st_read_result rr = st_read_file(path, ST_RECEIPT_MAX, &bytes, NULL);
        free(path);
        if (rr != ST_READ_OK) {
            st_buf_free(&bytes);
            continue;
        }
        char actual[65];
        st_err why;
        st_sha256_hex(bytes.p, bytes.len, actual);
        bool ok = strcmp(actual, hash) == 0;
        if (!ok) {
            st_err_set(err, "archived receipt %.16s... has been altered", hash);
        } else if (!st_receipt_verify(bytes.p, bytes.len, out, &why)) {
            st_err_set(err, "archived receipt %.16s... is invalid: %.300s", hash, why.msg);
            ok = false;
        } else if (!st_key_allowed(a->allowed_key_ids, out->key_id)) {
            st_err_set(err, "archived receipt %.16s... was signed by a key that is not allowed",
                       hash);
            st_receipt_free(out);
            ok = false;
        }
        st_buf_free(&bytes);
        return ok;
    }
    st_err_set(err, "earlier receipt %.16s... was not found in " ST_ARCHIVE_DIR, hash);
    return false;
}

bool st_chain_verify(const st_receipt *r, const char *root, const st_archive *a, size_t *length,
                     st_err *err) {
    char current[65];
    char previous[65] = "";
    memcpy(current, r->hash, sizeof current);
    if (r->previous_receipt_hash)
        memcpy(previous, r->previous_receipt_hash, sizeof previous);
    for (size_t n = 1; n <= MAX_CHAIN; n++) {
        if (strcmp(current, root) == 0) {
            *length = n;
            return true;
        }
        if (!previous[0]) {
            st_err_set(err, "the chain ends before reaching the expected root");
            return false;
        }
        st_receipt older;
        if (!st_archive_load(a, previous, &older, err))
            return false;
        memcpy(current, older.hash, sizeof current);
        previous[0] = '\0';
        if (older.previous_receipt_hash)
            memcpy(previous, older.previous_receipt_hash, sizeof previous);
        st_receipt_free(&older);
    }
    st_err_set(err, "the chain is too long");
    return false;
}
