/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/json.h"
#include "test.h"

#include <stdlib.h>

static char *canon(const char *s, size_t n) {
    st_err err;
    st_json *v = st_json_parse(s, n, &err);
    if (!v)
        return NULL;
    st_buf b = {0};
    st_jcs_write(v, NULL, &b);
    st_json_free(v);
    return b.p;
}

static bool rejects_n(const char *s, size_t n) {
    char *c = canon(s, n);
    free(c);
    return c == NULL;
}

/* Vectors shared with the Python verifier. */
static void test_vectors(void) {
    static const char *const names[] = {"rfc8785-sorting", "rfc8785-strings", "structure"};
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        char *in = st_asprintf("tests/vectors/jcs/%s.in.json", names[i]);
        char *out = st_asprintf("tests/vectors/jcs/%s.out.json", names[i]);
        st_buf a = {0}, b = {0};
        st_err err;
        CHECK(st_read_file(in, 65536, &a, &err) == ST_READ_OK);
        CHECK(st_read_file(out, 65536, &b, &err) == ST_READ_OK);
        char *got = canon(a.p, a.len);
        CHECK_STR(got, b.p);
        /* Canonical output must be a fixed point. */
        char *again = got ? canon(got, strlen(got)) : NULL;
        CHECK_STR(again, b.p);
        free(again);
        free(got);
        st_buf_free(&a);
        st_buf_free(&b);
        free(in);
        free(out);
    }
}

void test_json(void) {
    test_vectors();
    static const char *const bad[] = {"",
                                      " ",
                                      "{",
                                      "}",
                                      "[1,]",
                                      "{\"a\":1,}",
                                      "{\"a\"}",
                                      "{a:1}",
                                      "[1 2]",
                                      "01",
                                      "-0",
                                      "-",
                                      "+1",
                                      "1.0",
                                      "1e3",
                                      "9007199254740992",
                                      "-9007199254740992",
                                      "99999999999999999999999",
                                      "nul",
                                      "truex",
                                      "'a'",
                                      "\"a",
                                      "\"\\x\"",
                                      "\"\\u12\"",
                                      "\"\\u12g4\"",
                                      "\"\\ud800\"",
                                      "\"\\udc00\"",
                                      "\"\\ud800\\u0041\"",
                                      "\"\\ud800x\"",
                                      "\"\t\"",
                                      "\"\xff\"",
                                      "1 1",
                                      "{\"a\":1,\"a\":2}",
                                      "{\"a\":1,\"\\u0061\":2}",
                                      "[[[[[[[[[1]]]]]]]]]",
                                      "\"\\",
                                      "\xef\xbb\xbf{}",
                                      "NaN",
                                      "[1}",
                                      "{\"a\":1]",
                                      "// c\n1"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        if (!rejects_n(bad[i], strlen(bad[i])))
            fprintf(stderr, "accepted: %s\n", bad[i]);
        CHECK(rejects_n(bad[i], strlen(bad[i])));
    }
    CHECK(rejects_n("1\0", 2));
    static const char *const good[][2] = {{" [ 1 , -5 ] ", "[1,-5]"},
                                          {"9007199254740991", "9007199254740991"},
                                          {"-9007199254740991", "-9007199254740991"},
                                          {"[[[[[[[[1]]]]]]]]", "[[[[[[[[1]]]]]]]]"},
                                          {"{}", "{}"},
                                          {"[]", "[]"},
                                          {"\"\\u0000\"", "\"\\u0000\""},
                                          {"[true,false,null]", "[true,false,null]"},
                                          {"\"\x7f\"", "\"\x7f\""}};
    for (size_t i = 0; i < sizeof good / sizeof *good; i++) {
        char *c = canon(good[i][0], strlen(good[i][0]));
        CHECK_STR(c, good[i][1]);
        free(c);
    }
    st_json *nul = st_json_parse("\"a\\u0000b\"", 10, NULL);
    CHECK(nul && nul->str.len == 3 && st_json_cstr(nul) == NULL);
    st_json_free(nul);
    st_buf many = {0};
    st_buf_ch(&many, '{');
    for (int i = 0; i < 300; i++) {
        char *k = st_asprintf("%s\"k%d\":0", i ? "," : "", i);
        st_buf_str(&many, k);
        free(k);
    }
    st_buf_ch(&many, '}');
    CHECK(rejects_n(many.p, many.len));
    st_buf_free(&many);
}
