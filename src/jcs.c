/* SPDX-License-Identifier: Apache-2.0 */
/* RFC 8785 (JSON Canonicalization Scheme) for the integer-only JSON subset. */
#include "stanch/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void write_string(const st_buf *s, st_buf *out) {
    st_buf_ch(out, '"');
    for (size_t i = 0; i < s->len; i++) {
        char c = s->p[i];
        switch (c) {
        case '"':
            st_buf_str(out, "\\\"");
            break;
        case '\\':
            st_buf_str(out, "\\\\");
            break;
        case '\b':
            st_buf_str(out, "\\b");
            break;
        case '\t':
            st_buf_str(out, "\\t");
            break;
        case '\n':
            st_buf_str(out, "\\n");
            break;
        case '\f':
            st_buf_str(out, "\\f");
            break;
        case '\r':
            st_buf_str(out, "\\r");
            break;
        default:
            if ((uint8_t)c < 0x20) {
                char esc[7];
                snprintf(esc, sizeof esc, "\\u%04x", (unsigned)(uint8_t)c);
                st_buf_str(out, esc);
            } else {
                st_buf_ch(out, c);
            }
        }
    }
    st_buf_ch(out, '"');
}

/* First UTF-16 code unit of a code point. Two different code points that share
 * a high surrogate are already ordered correctly by their numeric value. */
static uint32_t first_unit(uint32_t cp) {
    return cp >= 0x10000 ? 0xd800 + ((cp - 0x10000) >> 10) : cp;
}

/* RFC 8785 orders keys by UTF-16 code units, which differs from UTF-8 byte
 * order for characters outside the Basic Multilingual Plane. */
static int cmp_utf16(const st_buf *a, const st_buf *b) {
    size_t i = 0;
    while (i < a->len && i < b->len) {
        uint32_t ca = 0, cb = 0;
        size_t k = st_utf8_decode(a->p + i, a->len - i, &ca);
        st_utf8_decode(b->p + i, b->len - i, &cb);
        if (ca != cb) {
            uint32_t ua = first_unit(ca), ub = first_unit(cb);
            if (ua != ub)
                return ua < ub ? -1 : 1;
            return ca < cb ? -1 : 1;
        }
        i += k ? k : 1;
    }
    return a->len == b->len ? 0 : (a->len < b->len ? -1 : 1);
}

typedef struct {
    const st_buf *key;
    const st_json *value;
} member;

static int cmp_member(const void *a, const void *b) {
    return cmp_utf16(((const member *)a)->key, ((const member *)b)->key);
}

static void write_object(const st_json *v, const char *skip, st_buf *out) {
    member *m = st_calloc(v->n, sizeof *m);
    size_t n = 0;
    for (size_t i = 0; i < v->n; i++) {
        if (skip && v->key[i].len == strlen(skip) && memcmp(v->key[i].p, skip, v->key[i].len) == 0)
            continue;
        m[n++] = (member){&v->key[i], v->item[i]};
    }
    qsort(m, n, sizeof *m, cmp_member);
    st_buf_ch(out, '{');
    for (size_t i = 0; i < n; i++) {
        if (i)
            st_buf_ch(out, ',');
        write_string(m[i].key, out);
        st_buf_ch(out, ':');
        st_jcs_write(m[i].value, NULL, out);
    }
    st_buf_ch(out, '}');
    free(m);
}

void st_jcs_write(const st_json *v, const char *skip, st_buf *out) {
    char num[32];
    switch (v->type) {
    case ST_NULL:
        st_buf_str(out, "null");
        break;
    case ST_BOOL:
        st_buf_str(out, v->boolean ? "true" : "false");
        break;
    case ST_INT:
        snprintf(num, sizeof num, "%" PRId64, v->integer);
        st_buf_str(out, num);
        break;
    case ST_STR:
        write_string(&v->str, out);
        break;
    case ST_ARR:
        st_buf_ch(out, '[');
        for (size_t i = 0; i < v->n; i++) {
            if (i)
                st_buf_ch(out, ',');
            st_jcs_write(v->item[i], NULL, out);
        }
        st_buf_ch(out, ']');
        break;
    case ST_OBJ:
        write_object(v, skip, out);
        break;
    }
}
