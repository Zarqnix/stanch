/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_UTIL_H
#define STANCH_UTIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#if defined(__GNUC__) || defined(__clang__)
#define ST_PRINTF(a, b) __attribute__((format(printf, a, b)))
#else
#define ST_PRINTF(a, b)
#endif

#define ST_VERSION "0.1.0-rc.4"

/* Process exit codes (DESIGN.md section 4.1). */
enum {
    ST_EXIT_OK = 0,
    ST_EXIT_INVALID = 1,
    ST_EXIT_UNREADABLE = 2,
    ST_EXIT_USAGE = 64,
    ST_EXIT_INTERNAL = 70,
    ST_EXIT_REFUSED = 71
};

/* Error text returned to a caller. Functions that take one return false or
 * NULL on failure and always fill it in. */
typedef struct {
    char msg[512];
} st_err;

void st_err_set(st_err *err, const char *fmt, ...) ST_PRINTF(2, 3);

/* Allocation helpers. They never return NULL: running out of memory ends the
 * process with ST_EXIT_INTERNAL, so no check can be silently skipped. */
void *st_malloc(size_t n);
void *st_calloc(size_t n, size_t size);
void *st_realloc(void *p, size_t n);
char *st_strdup(const char *s);
char *st_strndup(const char *s, size_t n);
char *st_asprintf(const char *fmt, ...) ST_PRINTF(1, 2);

/* Growable byte buffer. Once anything is appended, p[len] is always NUL. */
typedef struct {
    char *p;
    size_t len;
    size_t cap;
} st_buf;

void st_buf_add(st_buf *b, const void *data, size_t n);
void st_buf_str(st_buf *b, const char *s);
void st_buf_ch(st_buf *b, char c);
void st_buf_free(st_buf *b);

/* Growable list of owned strings. v is always NULL-terminated once used. */
typedef struct {
    char **v;
    size_t n;
} st_strv;

void st_strv_add(st_strv *l, const char *s);
void st_strv_take(st_strv *l, char *s);
void st_strv_sort_unique(st_strv *l);
bool st_strv_has(const st_strv *l, const char *s);
void st_strv_free(st_strv *l);

bool st_utf8_valid(const char *s, size_t n);
/* Decodes one code point. Returns its length, or 0 if the input is invalid. */
size_t st_utf8_decode(const char *s, size_t n, uint32_t *cp);
void st_utf8_encode(st_buf *b, uint32_t cp);

void st_hex(const uint8_t *in, size_t n, char *out);
/* True only for exactly n lowercase hexadecimal digits. */
bool st_is_hex(const char *s, size_t n);
/* Resolves links in the longest part of the path that exists. */
char *st_resolve(const char *path);

char *st_base64_encode(const uint8_t *in, size_t n);
/* Strict: requires padding, no whitespace, and zero unused bits. */
bool st_base64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len);

/* Reads a regular file of at most `max` bytes. */
typedef enum { ST_READ_OK, ST_READ_FAILED, ST_READ_TOO_LARGE } st_read_result;
st_read_result st_read_file(const char *path, size_t max, st_buf *out, st_err *err);

/* Atomically replaces `name` inside the open directory `dirfd`. */
bool st_write_atomic(int dirfd, const char *name, const void *data, size_t n, mode_t mode,
                     st_err *err);

/* Prints untrusted text with everything except printable ASCII escaped. */
void st_print_escaped(const char *s, size_t n);

void st_random(uint8_t *out, size_t n);

/* Clears secrets. Unlike memset, it cannot be optimized away. */
void st_wipe(void *p, size_t n);

#endif
