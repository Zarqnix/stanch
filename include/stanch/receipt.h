/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_RECEIPT_H
#define STANCH_RECEIPT_H

#include "../../src/crypto/crypto.h"
#include "stanch/json.h"
#include "stanch/util.h"

#define ST_RECEIPT_MAX ((size_t)1024 * 1024)
#define ST_RECEIPT_FILE "stanch_receipt.json"
#define ST_ARCHIVE_DIR ".stanch/receipts"
/* The only backend names a receipt may carry, one for each operating system. */
#ifdef __APPLE__
#define ST_BACKEND "seatbelt"
#else
#define ST_BACKEND "landlock"
#endif

/* Values recorded by the caller. Signing fills in everything else. */
typedef struct {
    const char *timestamp_utc; /* NULL: use the current time */
    const char *backend;
    const char *backend_version;
    char *const *command; /* NULL-terminated */
    int exit_code;
    const char *policy_hash;
    const char *network_mode;
    /* Negative means unknown and is recorded as null. Zero is a claim. */
    int64_t refusal_count;     /* exact; always unknown on macOS */
    int64_t refusal_count_min; /* at least this many */
    const char *git_head_sha;
    const char *git_diff_sha256;
    const char *previous_receipt_hash;
} st_receipt_input;

/* Produces the exact bytes of a signed receipt file. */
bool st_receipt_sign(const st_receipt_input *in, const st_signer *signer, st_buf *out, st_err *err);

/* A verified receipt. The strings point into `doc`. */
typedef struct {
    st_json *doc;
    char hash[65]; /* SHA-256 of the receipt file */
    const char *key_id;
    const char *git_head_sha;          /* may be NULL */
    const char *git_diff_sha256;       /* may be NULL */
    const char *previous_receipt_hash; /* may be NULL */
} st_receipt;

/* Checks syntax, schema, canonical form, key and signature. It does not decide
 * whether the signer is trusted. */
bool st_receipt_verify(const char *bytes, size_t n, st_receipt *out, st_err *err);
void st_receipt_free(st_receipt *r);

/* Keeps a copy of an earlier receipt, so that chains can be followed. */
bool st_receipt_archive(const char *workspace, const st_buf *bytes, st_err *err);
/* Writes the receipt and its archive copy into the workspace. */
bool st_receipt_store(const char *workspace, const st_buf *bytes, st_err *err);
/* For MCP servers, of which several can run at once: a file of its own in
 * .stanch/mcp. `name` receives its path within the workspace. */
bool st_receipt_store_mcp(const char *workspace, const st_buf *bytes, char **name, st_err *err);

/* --- chain.c --- */

typedef struct {
    const char *dirs[3]; /* places to look for <hash>.json; NULL-terminated */
    const st_strv *allowed_key_ids;
} st_archive;

/* Loads and verifies an earlier receipt by hash. */
bool st_archive_load(const st_archive *a, const char *hash, st_receipt *out, st_err *err);
bool st_key_allowed(const st_strv *allowed, const char *key_id);
/* Follows previous_receipt_hash from `r` until `root`. Sets the chain length. */
bool st_chain_verify(const st_receipt *r, const char *root, const st_archive *a, size_t *length,
                     st_err *err);

#endif
