/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/receipt.h"
#include "test.h"

#include <stdlib.h>
#include <unistd.h>

#define H64 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define H40 "0123456789abcdef0123456789abcdef01234567"

static char *cmd_args[] = {"echo", "h\xc3\xa9llo \"w\"\n", "", NULL};

static st_receipt_input sample(void) {
    return (st_receipt_input){.backend = ST_BACKEND,
                              .backend_version = "1",
                              .command = cmd_args,
                              .exit_code = 3,
                              .policy_hash = H64,
                              .network_mode = "none",
                              /* An exact count is only valid on Linux. */
                              .refusal_count = strcmp(ST_BACKEND, "landlock") == 0 ? 1500 : -1,
                              .refusal_count_min = 1500,
                              .git_head_sha = H40,
                              .git_diff_sha256 = H64};
}

static bool valid(const char *p, size_t n) {
    st_receipt r;
    st_err err;
    bool ok = st_receipt_verify(p, n, &r, &err);
    if (ok)
        st_receipt_free(&r);
    return ok;
}

/* Any change to any single byte, and any insertion or removal, must fail. */
static void test_tamper(const st_buf *good) {
    char *copy = st_strndup(good->p, good->len);
    int accepted = 0;
    for (size_t i = 0; i < good->len; i++) {
        for (int v = 0; v < 256; v++) {
            if ((char)v == good->p[i])
                continue;
            copy[i] = (char)v;
            accepted += valid(copy, good->len);
        }
        copy[i] = good->p[i];
    }
    CHECK(accepted == 0);
    free(copy);
    for (size_t i = 0; i <= good->len; i++) {
        st_buf ins = {0}, del = {0};
        st_buf_add(&ins, good->p, i);
        st_buf_ch(&ins, ' ');
        st_buf_add(&ins, good->p + i, good->len - i);
        accepted += valid(ins.p, ins.len);
        if (i < good->len) {
            st_buf_add(&del, good->p, i);
            st_buf_add(&del, good->p + i + 1, good->len - i - 1);
            accepted += valid(del.p, del.len);
        }
        st_buf_free(&ins);
        st_buf_free(&del);
    }
    CHECK(accepted == 0);
    CHECK(valid(good->p, good->len));
}

/* Signs a document with one field changed, so that only the schema can object. */
static bool resigned_is_valid(const st_buf *good, const st_signer *k, const char *field,
                              const char *json) {
    st_err err;
    st_json *doc = st_json_parse(good->p, good->len, &err);
    st_json *out = st_json_new(ST_OBJ);
    for (size_t i = 0; i < doc->n; i++) {
        const char *name = doc->key[i].p;
        if (strcmp(name, "signature") == 0 || strcmp(name, field) == 0)
            continue;
        st_buf b = {0};
        st_jcs_write(doc->item[i], NULL, &b);
        st_json_set(out, name, st_json_parse(b.p, b.len, &err));
        st_buf_free(&b);
    }
    if (json)
        st_json_set(out, field, st_json_parse(json, strlen(json), &err));
    st_buf payload = {0}, file = {0};
    uint8_t sig[ST_SIG_LEN];
    st_jcs_write(out, NULL, &payload);
    CHECK(st_sign(k, payload.p, payload.len, sig));
    char *b64 = st_base64_encode(sig, sizeof sig);
    st_json_set(out, "signature", st_json_str(b64));
    st_jcs_write(out, NULL, &file);
    bool ok = valid(file.p, file.len);
    free(b64);
    st_buf_free(&payload);
    st_buf_free(&file);
    st_json_free(out);
    st_json_free(doc);
    return ok;
}

#define PLATFORM_JSON(os, backend)                                                                 \
    "{\"arch\":\"arm64\",\"backend\":\"" backend "\",\"backend_version\":\"1\",\"os\":\"" os "\"}"
#define PLATFORM(os, backend)                                                                      \
    { "platform", PLATFORM_JSON(os, backend) }

/* The same document as if signed on Linux. The signature no longer matches, but
 * resigned_is_valid() replaces it. */
static void relabel(const st_buf *good, st_buf *out) {
    st_err err;
    st_json *doc = st_json_parse(good->p, good->len, &err), *copy = st_json_new(ST_OBJ);
    for (size_t i = 0; i < doc->n; i++) {
        const char *name = doc->key[i].p;
        st_buf b = {0};
        if (strcmp(name, "platform") == 0)
            st_buf_str(&b, PLATFORM_JSON("linux", "landlock"));
        else if (strcmp(name, "refusal_count") == 0)
            st_buf_str(&b, "1500");
        else
            st_jcs_write(doc->item[i], NULL, &b);
        st_json_set(copy, name, st_json_parse(b.p, b.len, &err));
        st_buf_free(&b);
    }
    st_jcs_write(copy, NULL, out);
    st_json_free(copy);
    st_json_free(doc);
}

static void test_schema(const st_buf *good, const st_signer *k) {
    static const char *const ok[][2] = {
        {"exit_code", "255"},
        PLATFORM("linux", "landlock"),
        {"refusal_count_min", "1500"},
        {"previous_receipt_hash", "\"" H64 "\""},
        {"timestamp_utc", "\"2028-02-29T23:59:59Z\""},
        {"git_head_sha", "\"" H64 "\""},
        {"command", "[\"a\",\"\"]"},
    };
    static const char *const bad[][2] = {
        {"schema_version", "2"},
        {"schema_version", "\"1\""},
        {"tool", "\"other\""},
        {"tool_version", "\"\""},
        {"key_id", "\"" H64 "\""},
        {"public_key", "\"AAAA\""},
        {"exit_code", "256"},
        {"exit_code", "-1"},
        {"exit_code", "null"},
        {"refusal_count", "-1"},
        {"refusal_count", "\"0\""},
        {"refusal_count", NULL},
        {"refusal_count_min", "-1"},
        {"refusal_count_min", "\"0\""},
        {"refusal_count_min", "1501"}, /* above the exact count */
        {"refusal_count_min", "1499"}, /* on Linux both must agree */
        {"refusal_count_min", "null"},
        {"refusal_count", "null"},
        {"refusal_count_min", NULL},
        PLATFORM("macos", "seatbelt"), /* the count is exact */
        {"policy_hash", "null"},
        {"policy_hash", "\"" H40 "\""},
        {"network_mode", "\"open\""},
        {"command", "[]"},
        {"command", "[\"\"]"},
        {"command", "[1]"},
        {"command", "\"ls\""},
        {"command", "[\"a\\u0000b\"]"},
        {"git_head_sha", "null"}, /* diff without head */
        {"git_head_sha", "\"abc\""},
        {"git_diff_sha256", "\"" H40 "\""},
        {"previous_receipt_hash", "\"\""},
        {"timestamp_utc", "\"2026-02-29T00:00:00Z\""},
        {"timestamp_utc", "\"2026-13-01T00:00:00Z\""},
        {"timestamp_utc", "\"2026-01-01T24:00:00Z\""},
        {"timestamp_utc", "\"2026-01-01 00:00:00Z\""},
        {"timestamp_utc", "\"2026-01-01T00:00:00+\""},
        {"platform", "\"linux\""},
        {"extra", "1"},
        PLATFORM("beos", "landlock"),
        PLATFORM("linux", "none"),
        PLATFORM("macos", "none"),
        PLATFORM("linux", "seatbelt"), /* a real name on the wrong system */
        PLATFORM("macos", "landlock"),
        PLATFORM("linux", "Landlock"),
        PLATFORM("linux", "landlock2"),
        PLATFORM("linux", "landloc"),
        PLATFORM("linux", " landlock"),
        {"platform", "{\"arch\":\"x86_64\",\"backend\":\"b\",\"os\":\"linux\"}"},
        {"exit_code", NULL},
        {"previous_receipt_hash", NULL},
    };
    for (size_t i = 0; i < sizeof ok / sizeof *ok; i++)
        CHECK(resigned_is_valid(good, k, ok[i][0], ok[i][1]));
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        bool v = resigned_is_valid(good, k, bad[i][0], bad[i][1]);
        if (v)
            fprintf(stderr, "accepted %s = %s\n", bad[i][0], bad[i][1] ? bad[i][1] : "(missing)");
        CHECK(!v);
    }
}

void test_receipt(void) {
    st_err err;
    st_buf enc = {0}, good = {0}, tmp = {0};
    CHECK(st_signer_generate(&enc, &err));
    st_signer *k = st_signer_decode(enc.p, enc.len, &err);
    CHECK(k != NULL);
    if (!k)
        return;
    st_receipt_input in = sample();
    CHECK(st_receipt_sign(&in, k, &good, &err));
    st_receipt r;
    CHECK(st_receipt_verify(good.p, good.len, &r, &err));
    CHECK_STR(r.git_head_sha, H40);
    CHECK(r.previous_receipt_hash == NULL);
    st_receipt_free(&r);
    test_tamper(&good);
    /* These start from a receipt with an exact count, so name Linux. */
    st_buf linux_doc = {0};
    relabel(&good, &linux_doc);
    test_schema(&linux_doc, k);
    st_buf_free(&linux_doc);

    in.command = (char *[]){"bad\xff", NULL};
    CHECK(!st_receipt_sign(&in, k, &tmp, &err));
    in = sample();
    in.policy_hash = "nope"; /* signing must never emit an invalid receipt */
    CHECK(!st_receipt_sign(&in, k, &tmp, &err));
    st_buf_free(&tmp);
    in = sample();
    in.refusal_count = -1;
    in.refusal_count_min = 2;
    /* A minimum alone is for macOS, and only Linux must refuse to sign it. */
    CHECK(st_receipt_sign(&in, k, &tmp, &err) == (strcmp(ST_BACKEND, "seatbelt") == 0));
    st_buf_free(&tmp);
    in.refusal_count_min = -1;
    CHECK(st_receipt_sign(&in, k, &tmp, &err));
    CHECK(strstr(tmp.p, "\"refusal_count\":null,\"refusal_count_min\":null,") != NULL);
    CHECK(resigned_is_valid(&tmp, k, "platform", PLATFORM_JSON("macos", "seatbelt")));
    CHECK(resigned_is_valid(&tmp, k, "platform", PLATFORM_JSON("linux", "landlock")));
    st_buf_free(&tmp);
    in.refusal_count_min = 2;
    in.refusal_count = 1; /* below the minimum of 2 */
    CHECK(!st_receipt_sign(&in, k, &tmp, &err));
    st_buf_free(&tmp);
    CHECK(!valid("[]", 2));

    /* Fixtures made by the independent Python implementation. */
    static const char *const fixtures[] = {"valid", "valid-macos-minimum", "valid-linux-uncounted"};
    for (size_t i = 0; i < sizeof fixtures / sizeof *fixtures; i++) {
        char *path = st_asprintf("tests/vectors/receipts/%s.json", fixtures[i]);
        CHECK(st_read_file(path, ST_RECEIPT_MAX, &tmp, &err) == ST_READ_OK);
        CHECK(valid(tmp.p, tmp.len));
        st_buf_free(&tmp);
        free(path);
    }
    static const char *const invalid[] = {"high-s",          "wrong-key-id",     "not-canonical",
                                          "off-curve",       "no-sandbox",       "unknown-backend",
                                          "count-below-min", "macos-exact-count"};
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; i++) {
        char *path = st_asprintf("tests/vectors/receipts/invalid-%s.json", invalid[i]);
        CHECK(st_read_file(path, ST_RECEIPT_MAX, &tmp, &err) == ST_READ_OK);
        CHECK(!valid(tmp.p, tmp.len));
        st_buf_free(&tmp);
        free(path);
    }

    CHECK(!st_receipt_store("/nonexistent", &good, &err));
    st_buf_free(&enc);
    st_buf_free(&good);
    st_signer_free(k);
}
