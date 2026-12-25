/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/receipt.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#define ST_OS "macos"
#elif defined(__linux__)
#define ST_OS "linux"
#else
#error "unsupported operating system"
#endif

#if defined(__x86_64__)
#define ST_ARCH "x86_64"
#elif defined(__aarch64__)
#define ST_ARCH "arm64"
#else
#error "unsupported architecture"
#endif

/* ---- Schema ---- */

static bool text(const st_json *v) {
    const char *s = st_json_cstr(v);
    return s && s[0];
}

static bool one_of(const st_json *v, const char *const *options) {
    const char *s = st_json_cstr(v);
    for (; s && *options; options++)
        if (strcmp(s, *options) == 0)
            return true;
    return false;
}

static bool hex64(const st_json *v) {
    const char *s = st_json_cstr(v);
    return s && st_is_hex(s, 64);
}

static bool hex64_or_null(const st_json *v) {
    return v->type == ST_NULL || hex64(v);
}

static bool object_id_or_null(const st_json *v) {
    const char *s = st_json_cstr(v);
    return v->type == ST_NULL || (s && (st_is_hex(s, 40) || st_is_hex(s, 64)));
}

static bool is_schema_version(const st_json *v) {
    return v->type == ST_INT && v->integer == 1;
}

static bool is_tool(const st_json *v) {
    return one_of(v, (const char *const[]){"stanch", NULL});
}

static bool is_exit_code(const st_json *v) {
    return v->type == ST_INT && v->integer >= 0 && v->integer <= 255;
}

static bool is_count_or_null(const st_json *v) {
    return v->type == ST_NULL || (v->type == ST_INT && v->integer >= 0);
}

static bool is_network_mode(const st_json *v) {
    return one_of(v, (const char *const[]){"none", "allow", "allowlist", NULL});
}

static bool is_command(const st_json *v) {
    if (v->type != ST_ARR || v->n == 0 || !text(v->item[0]))
        return false;
    for (size_t i = 0; i < v->n; i++)
        if (!st_json_cstr(v->item[i]))
            return false;
    return true;
}

static bool is_platform(const st_json *v) {
    return v->type == ST_OBJ && v->n == 4 && st_json_get(v, "os") && st_json_get(v, "arch") &&
           one_of(st_json_get(v, "os"), (const char *const[]){"linux", "macos", NULL}) &&
           one_of(st_json_get(v, "arch"), (const char *const[]){"x86_64", "arm64", NULL}) &&
           text(st_json_get(v, "backend")) && text(st_json_get(v, "backend_version"));
}

/* Exactly YYYY-MM-DDTHH:MM:SSZ, with a real calendar date. */
static bool is_timestamp(const st_json *v) {
    static const char shape[] = "dddd-dd-ddTdd:dd:ddZ";
    const char *s = st_json_cstr(v);
    if (!s || strlen(s) != sizeof shape - 1)
        return false;
    int num[6] = {0}, k = 0;
    for (size_t i = 0; i < sizeof shape - 1; i++) {
        if (shape[i] == 'd') {
            if (s[i] < '0' || s[i] > '9')
                return false;
            num[k] = num[k] * 10 + (s[i] - '0');
        } else {
            if (s[i] != shape[i])
                return false;
            k++;
            if (k > 5)
                break;
        }
    }
    static const int days[] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    int y = num[0], mo = num[1], d = num[2];
    if (mo < 1 || mo > 12)
        return false;
    bool leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    int max_day = days[mo - 1] + (mo == 2 && leap ? 1 : 0);
    return d >= 1 && d <= max_day && num[3] <= 23 && num[4] <= 59 && num[5] <= 59;
}

static const struct {
    const char *name;
    bool (*valid)(const st_json *);
} schema[] = {
    {"schema_version", is_schema_version},
    {"tool", is_tool},
    {"tool_version", text},
    {"key_id", hex64},
    {"public_key", text},
    {"timestamp_utc", is_timestamp},
    {"platform", is_platform},
    {"command", is_command},
    {"exit_code", is_exit_code},
    {"policy_hash", hex64},
    {"network_mode", is_network_mode},
    {"refusal_count", is_count_or_null},
    {"refusal_count_min", is_count_or_null},
    {"git_head_sha", object_id_or_null},
    {"git_diff_sha256", hex64_or_null},
    {"previous_receipt_hash", hex64_or_null},
    {"signature", text},
};
#define SCHEMA_LEN (sizeof schema / sizeof *schema)

/* A receipt is only evidence of containment if it names a sandbox that Stanch
 * implements on that operating system. There is deliberately no override. */
static bool check_backend(const st_json *platform, st_err *err) {
    static const char *const known[][2] = {{"linux", "landlock"}, {"macos", "seatbelt"}};
    const char *os = st_json_cstr(st_json_get(platform, "os"));
    const char *backend = st_json_cstr(st_json_get(platform, "backend"));
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (strcmp(os, known[i][0]) == 0 && strcmp(backend, known[i][1]) == 0)
            return true;
    if (strcmp(backend, "none") == 0)
        st_err_set(err, "the receipt says that no sandbox was used (backend: none)");
    else
        st_err_set(err, "unknown sandbox backend for %s: %.60s", os, backend);
    return false;
}

/* macOS can lose log events without saying so, so no exact count can be trusted
 * there. Linux counts exactly or not at all: a minimum on its own would hide what was
 * left out. */
static bool check_refusals(const st_json *doc, st_err *err) {
    const st_json *exact = st_json_get(doc, "refusal_count");
    const st_json *min = st_json_get(doc, "refusal_count_min");
    const char *os = st_json_cstr(st_json_get(st_json_get(doc, "platform"), "os"));
    const bool have_exact = exact->type != ST_NULL, have_min = min->type != ST_NULL;
    if (have_exact && strcmp(os, "macos") == 0) {
        st_err_set(err, "refusal_count must be null on macos");
        return false;
    }
    if (have_exact && have_min && exact->integer < min->integer) {
        st_err_set(err, "refusal_count is lower than refusal_count_min");
        return false;
    }
    if (strcmp(os, "linux") == 0 &&
        (have_exact != have_min || (have_exact && exact->integer != min->integer))) {
        st_err_set(err, "refusal_count and refusal_count_min must be the same on linux");
        return false;
    }
    return true;
}

static bool check_schema(const st_json *doc, st_err *err) {
    if (doc->type != ST_OBJ) {
        st_err_set(err, "the receipt is not a JSON object");
        return false;
    }
    for (size_t i = 0; i < SCHEMA_LEN; i++) {
        const st_json *v = st_json_get(doc, schema[i].name);
        if (!v) {
            st_err_set(err, "field %s is missing", schema[i].name);
            return false;
        }
        if (!schema[i].valid(v)) {
            st_err_set(err, "field %s has an invalid value", schema[i].name);
            return false;
        }
    }
    /* Keys are unique, so equal counts mean there are no unknown fields. */
    if (doc->n != SCHEMA_LEN) {
        st_err_set(err, "the receipt has unknown fields");
        return false;
    }
    if (st_json_get(doc, "git_head_sha")->type == ST_NULL &&
        st_json_get(doc, "git_diff_sha256")->type != ST_NULL) {
        st_err_set(err, "git_diff_sha256 is set without git_head_sha");
        return false;
    }
    return check_backend(st_json_get(doc, "platform"), err) && check_refusals(doc, err);
}

/* ---- Signing ---- */

static st_json *count_or_null(int64_t n) {
    return n < 0 ? st_json_new(ST_NULL) : st_json_int(n);
}

bool st_receipt_sign(const st_receipt_input *in, const st_signer *signer, st_buf *out,
                     st_err *err) {
    char now[32];
    const char *when = in->timestamp_utc;
    if (!when) {
        time_t t = time(NULL);
        struct tm tm;
        if (!gmtime_r(&t, &tm) || strftime(now, sizeof now, "%Y-%m-%dT%H:%M:%SZ", &tm) == 0) {
            st_err_set(err, "cannot read the clock");
            return false;
        }
        when = now;
    }
    uint8_t point[ST_POINT_LEN], spki[ST_SPKI_LEN];
    if (!st_signer_point(signer, point)) {
        st_err_set(err, "cannot read the public key");
        return false;
    }
    st_spki_from_point(point, spki);
    char key_id[65];
    st_sha256_hex(spki, sizeof spki, key_id);

    st_json *doc = st_json_new(ST_OBJ);
    st_json *platform = st_json_new(ST_OBJ);
    st_json *command = st_json_new(ST_ARR);
    st_json_set(platform, "os", st_json_str(ST_OS));
    st_json_set(platform, "arch", st_json_str(ST_ARCH));
    st_json_set(platform, "backend", st_json_str(in->backend));
    st_json_set(platform, "backend_version", st_json_str(in->backend_version));
    bool ok = true;
    for (char *const *a = in->command; *a; a++) {
        if (!st_utf8_valid(*a, strlen(*a))) {
            st_err_set(err, "a command argument is not valid UTF-8");
            ok = false;
        }
        st_json_push(command, st_json_str(*a));
    }
    char *b64 = st_base64_encode(spki, sizeof spki);
    st_json_set(doc, "schema_version", st_json_int(1));
    st_json_set(doc, "tool", st_json_str("stanch"));
    st_json_set(doc, "tool_version", st_json_str(ST_VERSION));
    st_json_set(doc, "key_id", st_json_str(key_id));
    st_json_set(doc, "public_key", st_json_str(b64));
    st_json_set(doc, "timestamp_utc", st_json_str(when));
    st_json_set(doc, "platform", platform);
    st_json_set(doc, "command", command);
    st_json_set(doc, "exit_code", st_json_int(in->exit_code));
    st_json_set(doc, "policy_hash", st_json_str(in->policy_hash));
    st_json_set(doc, "network_mode", st_json_str(in->network_mode));
    st_json_set(doc, "refusal_count", count_or_null(in->refusal_count));
    st_json_set(doc, "refusal_count_min", count_or_null(in->refusal_count_min));
    st_json_set(doc, "git_head_sha", st_json_str_or_null(in->git_head_sha));
    st_json_set(doc, "git_diff_sha256", st_json_str_or_null(in->git_diff_sha256));
    st_json_set(doc, "previous_receipt_hash", st_json_str_or_null(in->previous_receipt_hash));
    free(b64);

    st_buf payload = {0};
    uint8_t sig[ST_SIG_LEN];
    if (ok) {
        st_jcs_write(doc, NULL, &payload);
        ok = st_sign(signer, payload.p, payload.len, sig);
        if (!ok)
            st_err_set(err, "signing failed");
    }
    if (ok) {
        b64 = st_base64_encode(sig, sizeof sig);
        st_json_set(doc, "signature", st_json_str(b64));
        free(b64);
        st_jcs_write(doc, NULL, out);
        /* Never hand out a receipt that our own verifier would reject. */
        st_receipt check;
        ok = st_receipt_verify(out->p, out->len, &check, err);
        if (ok)
            st_receipt_free(&check);
    }
    st_buf_free(&payload);
    st_json_free(doc);
    return ok;
}

/* ---- Verification ---- */

bool st_receipt_verify(const char *bytes, size_t n, st_receipt *out, st_err *err) {
    *out = (st_receipt){0};
    if (n > ST_RECEIPT_MAX) {
        st_err_set(err, "the receipt is larger than 1 MiB");
        return false;
    }
    st_json *doc = st_json_parse(bytes, n, err);
    if (!doc)
        return false;
    st_buf canon = {0}, payload = {0};
    bool ok = check_schema(doc, err);
    if (ok) {
        st_jcs_write(doc, NULL, &canon);
        ok = canon.len == n && memcmp(canon.p, bytes, n) == 0;
        if (!ok)
            st_err_set(err, "the file is not in canonical (RFC 8785) form");
    }
    uint8_t spki[ST_SPKI_LEN], point[ST_POINT_LEN], sig[ST_SIG_LEN];
    size_t len = 0;
    if (ok) {
        ok = st_base64_decode(st_json_cstr(st_json_get(doc, "public_key")), spki, sizeof spki,
                              &len) &&
             st_point_from_spki(spki, len, point);
        if (!ok)
            st_err_set(err, "public_key is not a P-256 public key");
    }
    if (ok) {
        char key_id[65];
        st_sha256_hex(spki, sizeof spki, key_id);
        ok = strcmp(key_id, st_json_cstr(st_json_get(doc, "key_id"))) == 0;
        if (!ok)
            st_err_set(err, "key_id does not match public_key");
    }
    if (ok) {
        ok = st_base64_decode(st_json_cstr(st_json_get(doc, "signature")), sig, sizeof sig, &len) &&
             len == sizeof sig;
        if (!ok)
            st_err_set(err, "the signature is malformed");
    }
    if (ok) {
        st_jcs_write(doc, "signature", &payload);
        ok = st_verify(point, payload.p, payload.len, sig);
        if (!ok)
            st_err_set(err, "the signature does not match");
    }
    st_buf_free(&canon);
    st_buf_free(&payload);
    if (!ok) {
        st_json_free(doc);
        return false;
    }
    out->doc = doc;
    st_sha256_hex(bytes, n, out->hash);
    out->key_id = st_json_cstr(st_json_get(doc, "key_id"));
    out->git_head_sha = st_json_cstr(st_json_get(doc, "git_head_sha"));
    out->git_diff_sha256 = st_json_cstr(st_json_get(doc, "git_diff_sha256"));
    out->previous_receipt_hash = st_json_cstr(st_json_get(doc, "previous_receipt_hash"));
    return true;
}

void st_receipt_free(st_receipt *r) {
    st_json_free(r->doc);
    *r = (st_receipt){0};
}

/* ---- Storage ---- */

/* Opens a subdirectory, creating it if needed, and never follows a symlink. */
static int open_subdir(int parent, const char *name) {
    if (mkdirat(parent, name, 0755) != 0 && errno != EEXIST)
        return -1;
    return openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
}

static bool store(const char *workspace, const st_buf *bytes, bool current, st_err *err) {
    int ws = open(workspace, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int dot = ws < 0 ? -1 : open_subdir(ws, ".stanch");
    int archive = dot < 0 ? -1 : open_subdir(dot, "receipts");
    bool ok = archive >= 0;
    if (!ok) {
        st_err_set(err, "cannot open %s/" ST_ARCHIVE_DIR ": %s", workspace, strerror(errno));
    } else {
        char hash[65];
        st_sha256_hex(bytes->p, bytes->len, hash);
        char *name = st_asprintf("%s.json", hash);
        ok = st_write_atomic(archive, name, bytes->p, bytes->len, 0644, err) &&
             (!current || st_write_atomic(ws, ST_RECEIPT_FILE, bytes->p, bytes->len, 0644, err));
        free(name);
    }
    if (archive >= 0)
        close(archive);
    if (dot >= 0)
        close(dot);
    if (ws >= 0)
        close(ws);
    return ok;
}

bool st_receipt_store_mcp(const char *workspace, const st_buf *bytes, char **name, st_err *err) {
    int ws = open(workspace, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int dot = ws < 0 ? -1 : open_subdir(ws, ".stanch");
    int mcp = dot < 0 ? -1 : open_subdir(dot, "mcp");
    bool ok = mcp >= 0;
    *name = NULL;
    if (!ok) {
        st_err_set(err, "cannot open %s/.stanch/mcp: %s", workspace, strerror(errno));
    } else {
        uint8_t rnd[4];
        char hex[9], when[32];
        const time_t now = time(NULL);
        struct tm utc;
        st_random(rnd, sizeof rnd);
        st_hex(rnd, sizeof rnd, hex);
        gmtime_r(&now, &utc);
        strftime(when, sizeof when, "%Y%m%dT%H%M%SZ", &utc);
        char *file = st_asprintf("%s-%s.json", when, hex);
        ok = st_write_atomic(mcp, file, bytes->p, bytes->len, 0644, err);
        if (ok)
            *name = st_asprintf(".stanch/mcp/%s", file);
        free(file);
    }
    if (mcp >= 0)
        close(mcp);
    if (dot >= 0)
        close(dot);
    if (ws >= 0)
        close(ws);
    return ok;
}

bool st_receipt_archive(const char *workspace, const st_buf *bytes, st_err *err) {
    return store(workspace, bytes, false, err);
}

bool st_receipt_store(const char *workspace, const st_buf *bytes, st_err *err) {
    return store(workspace, bytes, true, err);
}
