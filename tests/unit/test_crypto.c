/* SPDX-License-Identifier: Apache-2.0 */
#include "src/crypto/crypto.h"
#include "test.h"

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static const uint8_t group_order[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51};

static void negate(uint8_t s[32]) {
    int borrow = 0;
    for (int i = 31; i >= 0; i--) {
        int d = group_order[i] - s[i] - borrow;
        borrow = d < 0;
        s[i] = (uint8_t)(d + (borrow ? 256 : 0));
    }
}

static void test_signatures(void) {
    st_err err;
    st_buf enc = {0};
    CHECK(st_signer_generate(&enc, &err));
    st_signer *k = st_signer_decode(enc.p, enc.len, &err);
    CHECK(k != NULL);
    if (!k)
        return;
    uint8_t point[ST_POINT_LEN], sig[ST_SIG_LEN], der[ST_DER_SIG_MAX];
    size_t n = 0;
    CHECK(st_signer_point(k, point));
    /* Many rounds, so both forms of s and short integers come up. */
    for (int i = 0; i < 300; i++) {
        CHECK(st_sign(k, &i, sizeof i, sig));
        CHECK(st_verify(point, &i, sizeof i, sig));
        int other = i + 1;
        CHECK(!st_verify(point, &other, sizeof other, sig));
        /* The mirrored signature is mathematically valid but not accepted. */
        uint8_t high[ST_SIG_LEN];
        memcpy(high, sig, sizeof high);
        negate(high + 32);
        CHECK(!st_sig_to_der(high, der, &n));
        CHECK(!st_verify(point, &i, sizeof i, high));
    }
    CHECK(st_sig_to_der(sig, der, &n));
    uint8_t back[ST_SIG_LEN];
    CHECK(st_sig_from_der(der, n, back) && memcmp(back, sig, sizeof sig) == 0);
    for (size_t cut = 0; cut < n; cut++)
        CHECK(!st_sig_from_der(der, cut, back));

    uint8_t zero[ST_SIG_LEN] = {0};
    CHECK(!st_verify(point, "x", 1, zero));
    memcpy(zero, group_order, 32);
    zero[63] = 1;
    CHECK(!st_verify(point, "x", 1, zero)); /* r == n */

    point[64] ^= 1; /* no longer on the curve */
    int last = 299;
    CHECK(!st_verify(point, &last, sizeof last, sig));
    st_signer_free(k);
    CHECK(st_signer_decode("junk", 4, &err) == NULL);
    CHECK(st_signer_decode(enc.p, enc.len / 2, &err) == NULL);
    st_buf_free(&enc);
}

static void test_der(void) {
    uint8_t sig[ST_SIG_LEN];
    static const uint8_t ok[] = {0x30, 6, 2, 1, 1, 2, 1, 1};
    static const uint8_t bad[][9] = {
        {0x30, 6, 2, 1, 0, 2, 1, 1},    /* r is zero */
        {0x30, 6, 2, 1, 0x81, 2, 1, 1}, /* negative */
        {0x30, 7, 2, 2, 0, 1, 2, 1, 1}, /* padded */
        {0x31, 6, 2, 1, 1, 2, 1, 1},    /* wrong tag */
        {0x30, 6, 3, 1, 1, 2, 1, 1},    /* wrong tag */
        {0x30, 7, 2, 1, 1, 2, 1, 1, 0}, /* trailing data */
        {0x30, 6, 2, 0, 2, 2, 1, 1},    /* empty integer */
        {0x30, 6, 2, 9, 1, 2, 1, 1},    /* overlong */
    };
    CHECK(st_sig_from_der(ok, sizeof ok, sig) && sig[31] == 1 && sig[63] == 1);
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(!st_sig_from_der(bad[i], (size_t)bad[i][1] + 2, sig));
}

static void test_keystore(void) {
    char base[] = "/tmp/stanch-key-XXXXXX";
    st_err err;
    CHECK(mkdtemp(base) != NULL);
    char *dir = st_asprintf("%s/a/stanch", base);
    char *file = st_asprintf("%s/%s", dir, st_key_file_name);
    char *parent = st_asprintf("%s/a", base);
    st_signer *one = st_keystore_open(dir, &err), *two = st_keystore_open(dir, &err);
    CHECK(one && two);
    uint8_t p1[ST_POINT_LEN] = {0}, p2[ST_POINT_LEN] = {1};
    if (one && two)
        CHECK(st_signer_point(one, p1) && st_signer_point(two, p2) &&
              memcmp(p1, p2, sizeof p1) == 0);
    st_signer_free(one);
    st_signer_free(two);
    struct stat sb;
    CHECK(stat(file, &sb) == 0 && (sb.st_mode & 0777) == 0600 && sb.st_nlink == 1);
    CHECK(stat(dir, &sb) == 0 && (sb.st_mode & 0777) == 0700);

    CHECK(chmod(file, 0640) == 0);
    CHECK(st_keystore_open(dir, &err) == NULL);
    CHECK(chmod(file, 0600) == 0 && chmod(dir, 0750) == 0);
    CHECK(st_keystore_open(dir, &err) == NULL);
    CHECK(chmod(dir, 0700) == 0);
    char *moved = st_asprintf("%s/moved", base);
    CHECK(rename(file, moved) == 0 && symlink(moved, file) == 0);
    CHECK(st_keystore_open(dir, &err) == NULL); /* symlinks are refused */
    CHECK(unlink(file) == 0 && unlink(moved) == 0 && rmdir(dir) == 0 && rmdir(parent) == 0 &&
          rmdir(base) == 0);
    free(moved);
    free(parent);
    free(file);
    free(dir);
}

void test_crypto(void) {
    char hex[65];
    st_sha256_hex("abc", 3, hex);
    CHECK_STR(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    st_sha256_hex("", 0, hex);
    CHECK_STR(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    test_signatures();
    test_der();
    test_keystore();
}
