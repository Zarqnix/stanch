/* SPDX-License-Identifier: Apache-2.0 */
#include "crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 }, BIT STRING } */
static const uint8_t spki_prefix[ST_SPKI_LEN - ST_POINT_LEN] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};

/* Order of the P-256 group, and half of it (rounded down). */
static const uint8_t order[32] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
                                  0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
                                  0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};
static const uint8_t half_order[32] = {
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8};

void st_sha256_hex(const void *data, size_t n, char out[65]) {
    uint8_t digest[32];
    if (!st_sha256(data, n, digest)) {
        fputs("stanch: SHA-256 is unavailable\n", stderr);
        exit(ST_EXIT_INTERNAL);
    }
    st_hex(digest, sizeof digest, out);
}

void st_spki_from_point(const uint8_t point[ST_POINT_LEN], uint8_t spki[ST_SPKI_LEN]) {
    memcpy(spki, spki_prefix, sizeof spki_prefix);
    memcpy(spki + sizeof spki_prefix, point, ST_POINT_LEN);
}

bool st_point_from_spki(const uint8_t *spki, size_t n, uint8_t point[ST_POINT_LEN]) {
    if (n != ST_SPKI_LEN || memcmp(spki, spki_prefix, sizeof spki_prefix) != 0 ||
        spki[sizeof spki_prefix] != 0x04)
        return false;
    memcpy(point, spki + sizeof spki_prefix, ST_POINT_LEN);
    return true;
}

/* Signatures are public, so none of this needs to run in constant time. */
static bool in_range(const uint8_t v[32]) {
    static const uint8_t zero[32] = {0};
    return memcmp(v, zero, 32) != 0 && memcmp(v, order, 32) < 0;
}

static bool read_der_int(const uint8_t **p, const uint8_t *end, uint8_t out[32]) {
    if (end - *p < 3 || (*p)[0] != 0x02)
        return false;
    size_t len = (*p)[1];
    const uint8_t *v = *p + 2;
    if (len == 0 || len > 33 || (size_t)(end - v) < len || (v[0] & 0x80))
        return false;
    *p = v + len;
    if (v[0] == 0) {
        if (len == 1 || !(v[1] & 0x80))
            return false; /* zero, or not minimally encoded */
        v++;
        len--;
    }
    if (len > 32)
        return false;
    memset(out, 0, 32);
    memcpy(out + 32 - len, v, len);
    return in_range(out);
}

bool st_sig_from_der(const uint8_t *der, size_t n, uint8_t sig[ST_SIG_LEN]) {
    if (n < 2 || n > ST_DER_SIG_MAX || der[0] != 0x30 || der[1] != n - 2)
        return false;
    const uint8_t *p = der + 2, *end = der + n;
    if (!read_der_int(&p, end, sig) || !read_der_int(&p, end, sig + 32) || p != end)
        return false;
    uint8_t *s = sig + 32;
    if (memcmp(s, half_order, 32) > 0) {
        int borrow = 0;
        for (int i = 31; i >= 0; i--) {
            int d = order[i] - s[i] - borrow;
            borrow = d < 0;
            s[i] = (uint8_t)(d + (borrow ? 256 : 0));
        }
    }
    return true;
}

static size_t write_der_int(const uint8_t v[32], uint8_t *out) {
    size_t skip = 0;
    while (skip < 31 && v[skip] == 0)
        skip++;
    size_t pad = (v[skip] & 0x80) ? 1 : 0, len = 32 - skip;
    out[0] = 0x02;
    out[1] = (uint8_t)(len + pad);
    out[2] = 0;
    memcpy(out + 2 + pad, v + skip, len);
    return 2 + pad + len;
}

bool st_sig_to_der(const uint8_t sig[ST_SIG_LEN], uint8_t der[ST_DER_SIG_MAX], size_t *der_len) {
    if (!in_range(sig) || !in_range(sig + 32) || memcmp(sig + 32, half_order, 32) > 0)
        return false;
    size_t n = 2;
    n += write_der_int(sig, der + n);
    n += write_der_int(sig + 32, der + n);
    der[0] = 0x30;
    der[1] = (uint8_t)(n - 2);
    *der_len = n;
    return true;
}

bool st_sign(const st_signer *s, const void *msg, size_t n, uint8_t sig[ST_SIG_LEN]) {
    uint8_t der[ST_DER_SIG_MAX];
    size_t der_len = 0;
    return st_signer_sign_der(s, msg, n, der, &der_len) && st_sig_from_der(der, der_len, sig);
}

bool st_verify(const uint8_t point[ST_POINT_LEN], const void *msg, size_t n,
               const uint8_t sig[ST_SIG_LEN]) {
    uint8_t der[ST_DER_SIG_MAX];
    size_t der_len = 0;
    return st_sig_to_der(sig, der, &der_len) && st_verify_der(point, msg, n, der, der_len);
}
