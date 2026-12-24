/* SPDX-License-Identifier: Apache-2.0 */
/* A deliberately small TOML subset. Anything outside it is an error, because a
 * security policy must never be silently misread. */
#include "stanch/policy.h"

#include <string.h>

typedef struct {
    const char *p, *end;
    size_t line;
    st_err *err;
} parser;

static bool fail(parser *ps, const char *what) {
    st_err_set(ps->err, "policy line %zu: %s", ps->line, what);
    return false;
}

static bool at(const parser *ps, char c) {
    return ps->p < ps->end && *ps->p == c;
}

static void skip_blank(parser *ps) {
    while (at(ps, ' ') || at(ps, '\t'))
        ps->p++;
}

static bool skip_comment(parser *ps) {
    if (!at(ps, '#'))
        return true;
    while (ps->p < ps->end && *ps->p != '\n') {
        uint8_t c = (uint8_t)*ps->p;
        bool crlf = c == '\r' && ps->end - ps->p > 1 && ps->p[1] == '\n';
        if ((c < 0x20 && c != '\t' && !crlf) || c == 0x7f)
            return fail(ps, "control character in comment");
        ps->p++;
    }
    return true;
}

static bool newline(parser *ps) {
    if (at(ps, '\r') && ps->end - ps->p > 1 && ps->p[1] == '\n')
        ps->p++;
    if (!at(ps, '\n'))
        return false;
    ps->p++;
    ps->line++;
    return true;
}

/* Blank space, comments and newlines, as allowed inside arrays. */
static bool skip_lines(parser *ps) {
    do {
        skip_blank(ps);
        if (!skip_comment(ps))
            return false;
    } while (newline(ps));
    return true;
}

static bool end_of_line(parser *ps) {
    skip_blank(ps);
    if (!skip_comment(ps))
        return false;
    if (ps->p == ps->end || newline(ps))
        return true;
    return fail(ps, "unexpected text");
}

static bool parse_key(parser *ps, st_buf *out) {
    while (ps->p < ps->end) {
        char c = *ps->p;
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok)
            break;
        st_buf_ch(out, c);
        ps->p++;
    }
    return out->len > 0 || fail(ps, "expected a plain key name");
}

static bool parse_unicode_escape(parser *ps, int digits, st_buf *out) {
    uint32_t cp = 0;
    for (int i = 0; i < digits; i++) {
        static const char hex[] = "0123456789abcdef0123456789ABCDEF";
        const char *hit = ps->p < ps->end && *ps->p ? strchr(hex, *ps->p) : NULL;
        if (!hit)
            return fail(ps, "bad unicode escape");
        cp = cp * 16 + (uint32_t)((hit - hex) % 16);
        ps->p++;
    }
    if (cp == 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff))
        return fail(ps, "bad unicode escape");
    st_utf8_encode(out, cp);
    return true;
}

static bool parse_string(parser *ps, st_buf *out) {
    char quote = *ps->p++;
    st_buf_str(out, "");
    while (ps->p < ps->end && *ps->p != quote) {
        uint8_t c = (uint8_t)*ps->p;
        if ((c < 0x20 && c != '\t') || c == 0x7f)
            return fail(ps, "control character or line break in string");
        if (c == '\\' && quote == '"') {
            ps->p++;
            char e = ps->p < ps->end ? *ps->p++ : '\0';
            if (e == 'u' || e == 'U') {
                if (!parse_unicode_escape(ps, e == 'u' ? 4 : 8, out))
                    return false;
                continue;
            }
            const char *from = "\"\\btnfr", *to = "\"\\\b\t\n\f\r";
            const char *hit = e ? strchr(from, e) : NULL;
            if (!hit)
                return fail(ps, "unknown escape in string");
            st_buf_ch(out, to[hit - from]);
            continue;
        }
        uint32_t cp;
        size_t k = st_utf8_decode(ps->p, (size_t)(ps->end - ps->p), &cp);
        if (k == 0)
            return fail(ps, "invalid UTF-8");
        st_buf_add(out, ps->p, k);
        ps->p += k;
    }
    if (ps->p == ps->end)
        return fail(ps, "unterminated string");
    ps->p++;
    /* An empty string followed by another quote would be a multi-line string. */
    if (at(ps, quote))
        return fail(ps, "multi-line strings are not supported");
    return true;
}

static bool parse_array(parser *ps, st_json *arr) {
    ps->p++;
    for (;;) {
        if (!skip_lines(ps))
            return false;
        if (at(ps, ']')) {
            ps->p++;
            return true;
        }
        if (!at(ps, '"') && !at(ps, '\''))
            return fail(ps, "arrays may contain only strings");
        st_json *s = st_json_new(ST_STR);
        st_json_push(arr, s);
        if (!parse_string(ps, &s->str) || !skip_lines(ps))
            return false;
        if (at(ps, ','))
            ps->p++;
        else if (!at(ps, ']'))
            return fail(ps, "expected ',' or ']'");
    }
}

static bool word(parser *ps, const char *w) {
    size_t n = strlen(w);
    if ((size_t)(ps->end - ps->p) < n || memcmp(ps->p, w, n) != 0)
        return false;
    ps->p += n;
    return true;
}

static bool parse_pair(parser *ps, st_json *table) {
    st_buf key = {0};
    st_json *v = NULL;
    bool ok = parse_key(ps, &key);
    if (ok && st_json_get(table, key.p))
        ok = fail(ps, "duplicate key");
    if (ok) {
        skip_blank(ps);
        if (at(ps, '='))
            ps->p++;
        else
            ok = fail(ps, "expected '='");
        skip_blank(ps);
    }
    if (ok) {
        if (at(ps, '"') || at(ps, '\'')) {
            v = st_json_new(ST_STR);
            ok = parse_string(ps, &v->str);
        } else if (at(ps, '[')) {
            v = st_json_new(ST_ARR);
            ok = parse_array(ps, v);
        } else if (word(ps, "true") || word(ps, "false")) {
            v = st_json_new(ST_BOOL);
            v->boolean = ps->p[-2] == 'u'; /* tr-u-e, not fal-s-e */
        } else {
            ok = fail(ps, "expected a string, a boolean or an array of strings");
        }
    }
    ok = ok && end_of_line(ps);
    if (ok)
        st_json_set(table, key.p, v);
    else
        st_json_free(v);
    st_buf_free(&key);
    return ok;
}

static bool parse_header(parser *ps, st_json *root, st_json **table) {
    st_buf name = {0};
    ps->p++;
    skip_blank(ps);
    bool ok = parse_key(ps, &name);
    skip_blank(ps);
    if (ok && !at(ps, ']'))
        ok = fail(ps, "expected ']'");
    if (ok) {
        ps->p++;
        if (st_json_get(root, name.p))
            ok = fail(ps, "duplicate table");
    }
    ok = ok && end_of_line(ps);
    if (ok) {
        *table = st_json_new(ST_OBJ);
        st_json_set(root, name.p, *table);
    }
    st_buf_free(&name);
    return ok;
}

st_json *st_toml_parse(const char *s, size_t n, st_err *err) {
    parser ps = {s, s + n, 1, err};
    st_json *root = st_json_new(ST_OBJ), *table = root;
    for (;;) {
        bool ok = skip_lines(&ps);
        if (ok && ps.p == ps.end)
            return root;
        if (ok)
            ok = at(&ps, '[') ? parse_header(&ps, root, &table) : parse_pair(&ps, table);
        if (!ok) {
            st_json_free(root);
            return NULL;
        }
    }
}
