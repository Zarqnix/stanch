/* SPDX-License-Identifier: Apache-2.0 */
/* Platform crypto backend. Everything about encodings lives in ecdsa.c so that
 * both platforms accept and produce exactly the same bytes. */
#ifndef STANCH_CRYPTO_H
#define STANCH_CRYPTO_H

#include "stanch/util.h"

#define ST_POINT_LEN 65 /* 0x04 || X || Y */
#define ST_SPKI_LEN 91  /* DER SubjectPublicKeyInfo for a P-256 key */
#define ST_SIG_LEN 64   /* r || s */
#define ST_DER_SIG_MAX 72

typedef struct st_signer st_signer;

/* --- Implemented by each backend --- */

bool st_sha256(const void *data, size_t n, uint8_t out[32]);
/* Name of the key file, which has a backend-specific format. */
extern const char *const st_key_file_name;
/* Creates a key pair, encoded in the backend's private key file format. */
bool st_signer_generate(st_buf *encoded, st_err *err);
st_signer *st_signer_decode(const void *encoded, size_t n, st_err *err);
void st_signer_free(st_signer *s);
bool st_signer_point(const st_signer *s, uint8_t point[ST_POINT_LEN]);
/* ECDSA P-256 with SHA-256 over `msg`, DER encoded. */
bool st_signer_sign_der(const st_signer *s, const void *msg, size_t n, uint8_t der[ST_DER_SIG_MAX],
                        size_t *der_len);
/* False if the point is not on the curve or the signature does not match. */
bool st_verify_der(const uint8_t point[ST_POINT_LEN], const void *msg, size_t n, const uint8_t *der,
                   size_t der_len);

/* --- Shared (ecdsa.c) --- */

void st_sha256_hex(const void *data, size_t n, char out[65]);
void st_spki_from_point(const uint8_t point[ST_POINT_LEN], uint8_t spki[ST_SPKI_LEN]);
bool st_point_from_spki(const uint8_t *spki, size_t n, uint8_t point[ST_POINT_LEN]);
/* Accepts only minimal DER with 0 < r, s < n, and converts s to its low form. */
bool st_sig_from_der(const uint8_t *der, size_t n, uint8_t sig[ST_SIG_LEN]);
/* Rejects out-of-range values and the high form of s. */
bool st_sig_to_der(const uint8_t sig[ST_SIG_LEN], uint8_t der[ST_DER_SIG_MAX], size_t *der_len);

bool st_sign(const st_signer *s, const void *msg, size_t n, uint8_t sig[ST_SIG_LEN]);
bool st_verify(const uint8_t point[ST_POINT_LEN], const void *msg, size_t n,
               const uint8_t sig[ST_SIG_LEN]);

/* --- Key store (keystore.c) --- */

/* Directory that holds the signing key, or NULL if there is no home directory. */
char *st_key_dir(st_err *err);
/* Loads the user's key, creating it on first use. Refuses unsafe permissions. */
st_signer *st_keystore_open(const char *dir, st_err *err);

#endif
