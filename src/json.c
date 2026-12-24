/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/json.h"

#include <stdlib.h>
#include <string.h>

st_json *st_json_new(st_json_type type) {
    st_json *v = st_calloc(1, sizeof *v);
    v->type = type;
    if (type == ST_STR)
        st_buf_str(&v->str, "");
    return v;
}

st_json *st_json_int(int64_t i) {
    st_json *v = st_json_new(ST_INT);
    v->integer = i;
    return v;
}

st_json *st_json_str(const char *s) {
    st_json *v = st_json_new(ST_STR);
    st_buf_str(&v->str, s);
    return v;
}

st_json *st_json_str_or_null(const char *s) {
    return s ? st_json_str(s) : st_json_new(ST_NULL);
}

st_json *st_json_strv(const st_strv *l) {
    st_json *a = st_json_new(ST_ARR);
    for (size_t i = 0; i < l->n; i++)
        st_json_push(a, st_json_str(l->v[i]));
    return a;
}

/* Grows at powers of two so that large documents stay linear. */
static bool must_grow(size_t n) {
    return (n & (n - 1)) == 0;
}

void st_json_push(st_json *arr, st_json *v) {
    if (must_grow(arr->n))
        arr->item = st_realloc(arr->item, (arr->n ? arr->n * 2 : 1) * sizeof *arr->item);
    arr->item[arr->n++] = v;
}

void st_json_set_n(st_json *obj, const char *key, size_t key_len, st_json *v) {
    if (must_grow(obj->n))
        obj->key = st_realloc(obj->key, (obj->n ? obj->n * 2 : 1) * sizeof *obj->key);
    st_buf k = {0};
    st_buf_add(&k, key, key_len);
    obj->key[obj->n] = k;
    st_json_push(obj, v);
}

void st_json_set(st_json *obj, const char *key, st_json *v) {
    st_json_set_n(obj, key, strlen(key), v);
}

st_json *st_json_get_n(const st_json *obj, const char *key, size_t key_len) {
    if (!obj || obj->type != ST_OBJ)
        return NULL;
    for (size_t i = 0; i < obj->n; i++)
        if (obj->key[i].len == key_len && memcmp(obj->key[i].p, key, key_len) == 0)
            return obj->item[i];
    return NULL;
}

st_json *st_json_get(const st_json *obj, const char *key) {
    return st_json_get_n(obj, key, strlen(key));
}

const char *st_json_cstr(const st_json *v) {
    if (!v || v->type != ST_STR || strlen(v->str.p) != v->str.len)
        return NULL;
    return v->str.p;
}

void st_json_free(st_json *v) {
    if (!v)
        return;
    for (size_t i = 0; i < v->n; i++) {
        st_json_free(v->item[i]);
        if (v->key)
            st_buf_free(&v->key[i]);
    }
    free(v->item);
    free(v->key);
    st_buf_free(&v->str);
    free(v);
}

/* Objects larger than this are rejected. It bounds the duplicate-key scan and
 * is far above anything the receipt or policy schema can contain. */
#define MAX_KEYS 256

typedef struct {
    const char *start, *p, *end;
    st_err *err;
} parser;

static bool fail(parser *ps, const char *what) {
    st_err_set(ps->err, "invalid JSON at byte %zu: %s", (size_t)(ps->p - ps->start), what);
    return false;
}

static void skip_ws(parser *ps) {
    while (ps->p < ps->end && (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
        ps->p++;
}

static bool literal(parser *ps, const char *word) {
    size_t n = strlen(word);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, word, n) != 0)
        return fail(ps, "unexpected character");
    ps->p += n;
    return true;
}

static bool hex4(parser *ps, uint32_t *out) {
    if (ps->end - ps->p < 4)
        return fail(ps, "short \\u escape");
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        char c = ps->p[i];
        uint32_t d;
        if (c >= '0' && c <= '9')
            d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (uint32_t)(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F')
            d = (uint32_t)(c - 'A') + 10;
        else
            return fail(ps, "bad \\u escape");
        v = v * 16 + d;
    }
    ps->p += 4;
    *out = v;
    return true;
}

static bool parse_escape(parser *ps, st_buf *out) {
    if (ps->p == ps->end)
        return fail(ps, "unfinished escape");
    char c = *ps->p++;
    switch (c) {
    case '"':
    case '\\':
    case '/':
        st_buf_ch(out, c);
        return true;
    case 'b':
        st_buf_ch(out, '\b');
        return true;
    case 'f':
        st_buf_ch(out, '\f');
        return true;
    case 'n':
        st_buf_ch(out, '\n');
        return true;
    case 'r':
        st_buf_ch(out, '\r');
        return true;
    case 't':
        st_buf_ch(out, '\t');
        return true;
    case 'u':
        break;
    default:
        return fail(ps, "unknown escape");
    }
    uint32_t cp, low;
    if (!hex4(ps, &cp))
        return false;
    if (cp >= 0xdc00 && cp <= 0xdfff)
        return fail(ps, "unpaired surrogate");
    if (cp >= 0xd800 && cp <= 0xdbff) {
        if (ps->end - ps->p < 2 || ps->p[0] != '\\' || ps->p[1] != 'u')
            return fail(ps, "unpaired surrogate");
        ps->p += 2;
        if (!hex4(ps, &low))
            return false;
        if (low < 0xdc00 || low > 0xdfff)
            return fail(ps, "unpaired surrogate");
        cp = 0x10000 + ((cp - 0xd800) << 10) + (low - 0xdc00);
    }
    st_utf8_encode(out, cp);
    return true;
}

static bool parse_string(parser *ps, st_buf *out) {
    if (ps->p == ps->end || *ps->p != '"')
        return fail(ps, "expected a string");
    ps->p++;
    st_buf_str(out, "");
    while (ps->p < ps->end) {
        uint8_t c = (uint8_t)*ps->p;
        if (c == '"') {
            ps->p++;
            return true;
        }
        if (c < 0x20)
            return fail(ps, "control character in string");
        if (c == '\\') {
            ps->p++;
            if (!parse_escape(ps, out))
                return false;
            continue;
        }
        uint32_t cp;
        size_t k = st_utf8_decode(ps->p, (size_t)(ps->end - ps->p), &cp);
        if (k == 0)
            return fail(ps, "invalid UTF-8");
        st_buf_add(out, ps->p, k);
        ps->p += k;
    }
    return fail(ps, "unterminated string");
}

static bool parse_int(parser *ps, st_json *v) {
    bool neg = *ps->p == '-';
    if (neg)
        ps->p++;
    const char *digits = ps->p;
    int64_t n = 0;
    while (ps->p < ps->end && *ps->p >= '0' && *ps->p <= '9') {
        n = n * 10 + (*ps->p - '0');
        if (n > ST_JSON_MAX_INT)
            return fail(ps, "number out of range");
        ps->p++;
    }
    if (ps->p == digits)
        return fail(ps, "unexpected character");
    if (*digits == '0' && (ps->p - digits > 1 || neg))
        return fail(ps, "non-canonical number");
    if (ps->p < ps->end && (*ps->p == '.' || *ps->p == 'e' || *ps->p == 'E'))
        return fail(ps, "only integers are supported");
    v->integer = neg ? -n : n;
    return true;
}

static st_json *parse_value(parser *ps, int depth);

static bool parse_members(parser *ps, st_json *v, int depth) {
    bool object = v->type == ST_OBJ;
    char close = object ? '}' : ']';
    ps->p++;
    skip_ws(ps);
    if (ps->p < ps->end && *ps->p == close) {
        ps->p++;
        return true;
    }
    for (;;) {
        st_buf key = {0};
        skip_ws(ps);
        if (object) {
            bool ok = parse_string(ps, &key);
            if (ok && v->n >= MAX_KEYS)
                ok = fail(ps, "too many keys");
            if (ok && st_json_get_n(v, key.p, key.len))
                ok = fail(ps, "duplicate key");
            if (ok) {
                skip_ws(ps);
                if (ps->p == ps->end || *ps->p != ':')
                    ok = fail(ps, "expected ':'");
                else
                    ps->p++;
            }
            if (!ok) {
                st_buf_free(&key);
                return false;
            }
        }
        st_json *child = parse_value(ps, depth + 1);
        if (child && object)
            st_json_set_n(v, key.p, key.len, child);
        else if (child)
            st_json_push(v, child);
        st_buf_free(&key);
        if (!child)
            return false;
        skip_ws(ps);
        if (ps->p < ps->end && *ps->p == ',') {
            ps->p++;
            continue;
        }
        if (ps->p < ps->end && *ps->p == close) {
            ps->p++;
            return true;
        }
        return fail(ps, object ? "expected ',' or '}'" : "expected ',' or ']'");
    }
}

static st_json *parse_value(parser *ps, int depth) {
    skip_ws(ps);
    if (ps->p == ps->end) {
        fail(ps, "unexpected end");
        return NULL;
    }
    st_json *v;
    bool ok;
    switch (*ps->p) {
    case '{':
    case '[':
        if (depth >= ST_JSON_MAX_DEPTH) {
            fail(ps, "nested too deeply");
            return NULL;
        }
        v = st_json_new(*ps->p == '{' ? ST_OBJ : ST_ARR);
        ok = parse_members(ps, v, depth);
        break;
    case '"':
        v = st_json_new(ST_STR);
        ok = parse_string(ps, &v->str);
        break;
    case 't':
    case 'f':
        v = st_json_new(ST_BOOL);
        v->boolean = *ps->p == 't';
        ok = literal(ps, v->boolean ? "true" : "false");
        break;
    case 'n':
        v = st_json_new(ST_NULL);
        ok = literal(ps, "null");
        break;
    default:
        v = st_json_new(ST_INT);
        ok = parse_int(ps, v);
        break;
    }
    if (!ok) {
        st_json_free(v);
        return NULL;
    }
    return v;
}

st_json *st_json_parse(const char *s, size_t n, st_err *err) {
    parser ps = {s, s, s + n, err};
    st_json *v = parse_value(&ps, 0);
    if (!v)
        return NULL;
    skip_ws(&ps);
    if (ps.p != ps.end) {
        fail(&ps, "unexpected data after the document");
        st_json_free(v);
        return NULL;
    }
    return v;
}
