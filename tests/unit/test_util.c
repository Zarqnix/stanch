/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/util.h"
#include "test.h"

#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static bool decodes(const char *s) {
    uint8_t out[64];
    size_t n;
    return st_base64_decode(s, out, sizeof out, &n);
}

static void test_base64(void) {
    static const char *const pairs[][2] = {{"", ""},
                                           {"f", "Zg=="},
                                           {"fo", "Zm8="},
                                           {"foo", "Zm9v"},
                                           {"foob", "Zm9vYg=="},
                                           {"fooba", "Zm9vYmE="},
                                           {"foobar", "Zm9vYmFy"}};
    for (size_t i = 0; i < sizeof pairs / sizeof *pairs; i++) {
        uint8_t out[16];
        size_t n = 99;
        char *e = st_base64_encode((const uint8_t *)pairs[i][0], strlen(pairs[i][0]));
        CHECK_STR(e, pairs[i][1]);
        CHECK(st_base64_decode(e, out, sizeof out, &n) && n == strlen(pairs[i][0]) &&
              memcmp(out, pairs[i][0], n) == 0);
        free(e);
    }
    static const char *const bad[] = {"Zg",   "Zg=",      "Zh==",      "Zm9=",  "Z===",
                                      "====", "Zg==Zg==", "Zm9v\n",    "Zm 9v", "Zm9-",
                                      "Zm=v", "=m9v",     "Zg==\n\n\n"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(!decodes(bad[i]));
    uint8_t small[2];
    size_t n;
    CHECK(!st_base64_decode("Zm9v", small, sizeof small, &n));
}

static void test_utf8(void) {
    static const char *const good[] = {
        "", "abc", "\xc3\xa9", "\xe2\x82\xac", "\xf0\x9f\x98\x80", "\xf4\x8f\xbf\xbf"};
    static const char *const bad[] = {"\x80",         "\xc3",         "\xc0\xaf",
                                      "\xe0\x80\xaf", "\xed\xa0\x80", "\xf4\x90\x80\x80",
                                      "\xff",         "\xf0\x9f\x98"};
    for (size_t i = 0; i < sizeof good / sizeof *good; i++)
        CHECK(st_utf8_valid(good[i], strlen(good[i])));
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
        CHECK(!st_utf8_valid(bad[i], strlen(bad[i])));
}

static void test_files(void) {
    char dir[] = "/tmp/stanch-unit-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    int fd = open(dir, O_RDONLY | O_DIRECTORY);
    char *path = st_asprintf("%s/f", dir), *fifo = st_asprintf("%s/p", dir);
    st_err err;
    st_buf b = {0};
    CHECK(st_write_atomic(fd, "f", "one", 3, 0600, &err));
    CHECK(st_write_atomic(fd, "f", "three", 5, 0600, &err));
    CHECK(st_read_file(path, 5, &b, &err) == ST_READ_OK);
    CHECK_STR(b.p, "three");
    st_buf_free(&b);
    CHECK(st_read_file(path, 4, &b, &err) == ST_READ_TOO_LARGE);
    st_buf_free(&b);
    CHECK(st_read_file(dir, 10, &b, &err) == ST_READ_FAILED);
    CHECK(mkfifo(fifo, 0600) == 0);
    CHECK(st_read_file(fifo, 10, &b, &err) == ST_READ_FAILED); /* must not hang */
    CHECK(unlink(fifo) == 0);
    CHECK(st_read_file(fifo, 10, &b, &err) == ST_READ_FAILED);
    CHECK(!st_write_atomic(fd, "no/such", "x", 1, 0600, &err));
    CHECK(unlink(path) == 0);
    close(fd);
    CHECK(rmdir(dir) == 0); /* fails if a temporary file was left behind */
    free(fifo);
    free(path);
}

void test_util(void) {
    test_base64();
    test_utf8();
    test_files();
    CHECK(st_is_hex("00ff", 4) && !st_is_hex("00FF", 4) && !st_is_hex("00f", 4) &&
          !st_is_hex("00fg", 4));
    st_strv l = {0};
    st_strv_add(&l, "b");
    st_strv_add(&l, "a");
    st_strv_add(&l, "b");
    st_strv_sort_unique(&l);
    CHECK(l.n == 2 && strcmp(l.v[0], "a") == 0 && strcmp(l.v[1], "b") == 0 && !l.v[2]);
    st_strv_free(&l);
    uint8_t r1[32] = {0}, r2[32] = {0};
    st_random(r1, sizeof r1);
    st_random(r2, sizeof r2);
    CHECK(memcmp(r1, r2, sizeof r1) != 0);
}
