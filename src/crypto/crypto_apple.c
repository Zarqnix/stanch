/* SPDX-License-Identifier: Apache-2.0 */
/* macOS Security framework backend. The key file holds the framework's external
 * representation of a P-256 private key: 0x04 || X || Y || K (97 bytes). */
#include "crypto.h"

#include <CommonCrypto/CommonDigest.h>
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdlib.h>
#include <string.h>

#define PRIVATE_LEN 97

struct st_signer {
    SecKeyRef key;
    uint8_t point[ST_POINT_LEN];
};

const char *const st_key_file_name = "key.p256";

static void release(CFTypeRef ref) {
    if (ref)
        CFRelease(ref);
}

bool st_sha256(const void *data, size_t n, uint8_t out[32]) {
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    const uint8_t *p = data;
    while (n > 0) {
        CC_LONG chunk = n > 0x40000000 ? 0x40000000 : (CC_LONG)n;
        CC_SHA256_Update(&ctx, p, chunk);
        p += chunk;
        n -= chunk;
    }
    CC_SHA256_Final(out, &ctx);
    return true;
}

static CFDictionaryRef key_attributes(CFStringRef key_class) {
    int bits = 256;
    CFNumberRef size = CFNumberCreate(NULL, kCFNumberIntType, &bits);
    const void *names[] = {kSecAttrKeyType, kSecAttrKeySizeInBits, kSecAttrKeyClass};
    const void *values[] = {kSecAttrKeyTypeECSECPrimeRandom, size, key_class};
    CFDictionaryRef d =
        CFDictionaryCreate(NULL, names, values, key_class ? 3 : 2, &kCFTypeDictionaryKeyCallBacks,
                           &kCFTypeDictionaryValueCallBacks);
    release(size);
    return d;
}

static SecKeyRef import_key(const void *bytes, size_t n, CFStringRef key_class) {
    CFDataRef data = CFDataCreate(NULL, bytes, (CFIndex)n);
    CFDictionaryRef attrs = key_attributes(key_class);
    CFErrorRef error = NULL;
    SecKeyRef key = data && attrs ? SecKeyCreateWithData(data, attrs, &error) : NULL;
    release(error);
    release(attrs);
    release(data);
    return key;
}

static bool copy_exact(CFDataRef data, uint8_t *out, CFIndex n) {
    if (!data || CFDataGetLength(data) != n)
        return false;
    memcpy(out, CFDataGetBytePtr(data), (size_t)n);
    return true;
}

static bool public_point(SecKeyRef key, uint8_t point[ST_POINT_LEN]) {
    SecKeyRef pub = SecKeyCopyPublicKey(key);
    CFDataRef data = pub ? SecKeyCopyExternalRepresentation(pub, NULL) : NULL;
    bool ok = copy_exact(data, point, ST_POINT_LEN) && point[0] == 0x04;
    release(data);
    release(pub);
    return ok;
}

bool st_signer_generate(st_buf *encoded, st_err *err) {
    CFDictionaryRef attrs = key_attributes(NULL);
    SecKeyRef key = attrs ? SecKeyCreateRandomKey(attrs, NULL) : NULL;
    CFDataRef data = key ? SecKeyCopyExternalRepresentation(key, NULL) : NULL;
    uint8_t raw[PRIVATE_LEN];
    bool ok = copy_exact(data, raw, PRIVATE_LEN);
    if (ok)
        st_buf_add(encoded, raw, sizeof raw);
    else
        st_err_set(err, "the Security framework could not create a P-256 key");
    memset_s(raw, sizeof raw, 0, sizeof raw);
    release(data);
    release(key);
    release(attrs);
    return ok;
}

st_signer *st_signer_decode(const void *encoded, size_t n, st_err *err) {
    SecKeyRef key = n == PRIVATE_LEN ? import_key(encoded, n, kSecAttrKeyClassPrivate) : NULL;
    uint8_t point[ST_POINT_LEN];
    if (!key || !public_point(key, point)) {
        release(key);
        st_err_set(err, "the signing key is not a readable P-256 private key");
        return NULL;
    }
    st_signer *s = st_calloc(1, sizeof *s);
    s->key = key;
    memcpy(s->point, point, sizeof point);
    return s;
}

void st_signer_free(st_signer *s) {
    if (!s)
        return;
    release(s->key);
    free(s);
}

bool st_signer_point(const st_signer *s, uint8_t point[ST_POINT_LEN]) {
    memcpy(point, s->point, ST_POINT_LEN);
    return true;
}

bool st_signer_sign_der(const st_signer *s, const void *msg, size_t n, uint8_t der[ST_DER_SIG_MAX],
                        size_t *der_len) {
    CFDataRef data = CFDataCreate(NULL, msg, (CFIndex)n);
    CFDataRef sig = data ? SecKeyCreateSignature(
                               s->key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, data, NULL)
                         : NULL;
    bool ok = sig && CFDataGetLength(sig) <= ST_DER_SIG_MAX;
    if (ok) {
        *der_len = (size_t)CFDataGetLength(sig);
        memcpy(der, CFDataGetBytePtr(sig), *der_len);
    }
    release(sig);
    release(data);
    return ok;
}

bool st_verify_der(const uint8_t point[ST_POINT_LEN], const void *msg, size_t n, const uint8_t *der,
                   size_t der_len) {
    /* Import fails if the point is not on the curve. */
    SecKeyRef key = import_key(point, ST_POINT_LEN, kSecAttrKeyClassPublic);
    CFDataRef data = CFDataCreate(NULL, msg, (CFIndex)n);
    CFDataRef sig = CFDataCreate(NULL, der, (CFIndex)der_len);
    CFErrorRef error = NULL;
    bool ok = key && data && sig &&
              SecKeyVerifySignature(key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, data, sig,
                                    &error);
    release(error);
    release(sig);
    release(data);
    release(key);
    return ok;
}
