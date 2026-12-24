/* SPDX-License-Identifier: Apache-2.0 */
/* OpenSSL 3 backend. Uses only EVP interfaces available in 3.0.2. */
#include "crypto.h"

#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <stdlib.h>
#include <string.h>

struct st_signer {
    EVP_PKEY *key;
    uint8_t point[ST_POINT_LEN];
};

const char *const st_key_file_name = "key.pem";

bool st_sha256(const void *data, size_t n, uint8_t out[32]) {
    unsigned len = 0;
    return EVP_Digest(data, n, out, &len, EVP_sha256(), NULL) == 1 && len == 32;
}

bool st_signer_generate(st_buf *encoded, st_err *err) {
    bool ok = false;
    EVP_PKEY *key = EVP_EC_gen("P-256");
    BIO *bio = BIO_new(BIO_s_mem());
    char *pem = NULL;
    if (key && bio && PEM_write_bio_PKCS8PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) == 1) {
        long n = BIO_get_mem_data(bio, &pem);
        if (n > 0) {
            st_buf_add(encoded, pem, (size_t)n);
            OPENSSL_cleanse(pem, (size_t)n);
            ok = true;
        }
    }
    if (!ok)
        st_err_set(err, "OpenSSL could not create a P-256 key");
    BIO_free(bio);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return ok;
}

/* Never prompts for a passphrase: encrypted keys are simply not supported. */
static int no_passphrase(char *buf, int size, int rwflag, void *u) {
    (void)buf, (void)size, (void)rwflag, (void)u;
    return 0;
}

st_signer *st_signer_decode(const void *encoded, size_t n, st_err *err) {
    st_signer *s = NULL;
    EVP_PKEY *key = NULL;
    unsigned char *spki = NULL;
    BIO *bio = n <= 65536 ? BIO_new_mem_buf(encoded, (int)n) : NULL;
    if (bio)
        key = PEM_read_bio_PrivateKey(bio, NULL, no_passphrase, NULL);
    if (key) {
        int len = i2d_PUBKEY(key, &spki);
        uint8_t point[ST_POINT_LEN];
        /* The exact SPKI match also proves that this is an EC P-256 key. */
        if (len > 0 && st_point_from_spki(spki, (size_t)len, point)) {
            s = st_calloc(1, sizeof *s);
            s->key = key;
            key = NULL;
            memcpy(s->point, point, sizeof point);
        }
    }
    if (!s)
        st_err_set(err, "the signing key is not a readable, unencrypted P-256 private key");
    OPENSSL_free(spki);
    EVP_PKEY_free(key);
    BIO_free(bio);
    ERR_clear_error();
    return s;
}

void st_signer_free(st_signer *s) {
    if (!s)
        return;
    EVP_PKEY_free(s->key);
    free(s);
}

bool st_signer_point(const st_signer *s, uint8_t point[ST_POINT_LEN]) {
    memcpy(point, s->point, ST_POINT_LEN);
    return true;
}

bool st_signer_sign_der(const st_signer *s, const void *msg, size_t n, uint8_t der[ST_DER_SIG_MAX],
                        size_t *der_len) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    *der_len = ST_DER_SIG_MAX;
    bool ok = ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, s->key) == 1 &&
              EVP_DigestSign(ctx, der, der_len, msg, n) == 1;
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
    return ok;
}

bool st_verify_der(const uint8_t point[ST_POINT_LEN], const void *msg, size_t n, const uint8_t *der,
                   size_t der_len) {
    uint8_t spki[ST_SPKI_LEN];
    st_spki_from_point(point, spki);
    const unsigned char *p = spki;
    /* Decoding fails if the point is not on the curve. */
    EVP_PKEY *key = d2i_PUBKEY(NULL, &p, sizeof spki);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    bool ok = key && ctx && EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) == 1 &&
              EVP_DigestVerify(ctx, der, der_len, msg, n) == 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return ok;
}
