/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/util.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

void st_err_set(st_err *err, const char *fmt, ...) {
    if (!err)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err->msg, sizeof err->msg, fmt, ap);
    va_end(ap);
}

static void *check_alloc(void *p) {
    if (!p) {
        fputs("stanch: out of memory\n", stderr);
        exit(ST_EXIT_INTERNAL);
    }
    return p;
}

void *st_malloc(size_t n) {
    return check_alloc(malloc(n ? n : 1));
}

void *st_calloc(size_t n, size_t size) {
    return check_alloc(calloc(n ? n : 1, size ? size : 1));
}

void *st_realloc(void *p, size_t n) {
    return check_alloc(realloc(p, n ? n : 1));
}

char *st_strndup(const char *s, size_t n) {
    char *p = st_malloc(n + 1);
    memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

char *st_strdup(const char *s) {
    return st_strndup(s, strlen(s));
}

char *st_asprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0)
        check_alloc(NULL);
    size_t size = (size_t)n + 1;
    char *p = st_malloc(size);
    va_start(ap, fmt);
    vsnprintf(p, size, fmt, ap);
    va_end(ap);
    return p;
}

void st_buf_add(st_buf *b, const void *data, size_t n) {
    if (n > SIZE_MAX / 4 || b->len > SIZE_MAX / 4)
        check_alloc(NULL);
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 64;
        while (cap < b->len + n + 1)
            cap *= 2;
        b->p = st_realloc(b->p, cap);
        b->cap = cap;
    }
    if (n)
        memcpy(b->p + b->len, data, n);
    b->len += n;
    b->p[b->len] = '\0';
}

void st_buf_str(st_buf *b, const char *s) {
    st_buf_add(b, s, strlen(s));
}

void st_buf_ch(st_buf *b, char c) {
    st_buf_add(b, &c, 1);
}

void st_buf_free(st_buf *b) {
    free(b->p);
    *b = (st_buf){0};
}

void st_strv_take(st_strv *l, char *s) {
    l->v = st_realloc(l->v, (l->n + 2) * sizeof *l->v);
    l->v[l->n++] = s;
    l->v[l->n] = NULL;
}

void st_strv_add(st_strv *l, const char *s) {
    st_strv_take(l, st_strdup(s));
}

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

void st_strv_sort_unique(st_strv *l) {
    if (l->n < 2)
        return;
    qsort(l->v, l->n, sizeof *l->v, cmp_str);
    size_t out = 1;
    for (size_t i = 1; i < l->n; i++) {
        if (strcmp(l->v[i], l->v[out - 1]) == 0)
            free(l->v[i]);
        else
            l->v[out++] = l->v[i];
    }
    l->n = out;
    l->v[out] = NULL;
}

bool st_strv_has(const st_strv *l, const char *s) {
    for (size_t i = 0; i < l->n; i++)
        if (strcmp(l->v[i], s) == 0)
            return true;
    return false;
}

void st_strv_free(st_strv *l) {
    for (size_t i = 0; i < l->n; i++)
        free(l->v[i]);
    free(l->v);
    *l = (st_strv){0};
}

size_t st_utf8_decode(const char *str, size_t n, uint32_t *cp) {
    const uint8_t *s = (const uint8_t *)str;
    if (n == 0)
        return 0;
    if (s[0] < 0x80) {
        *cp = s[0];
        return 1;
    }
    size_t len;
    uint32_t c, min;
    if ((s[0] & 0xe0) == 0xc0) {
        len = 2, c = s[0] & 0x1fu, min = 0x80;
    } else if ((s[0] & 0xf0) == 0xe0) {
        len = 3, c = s[0] & 0x0fu, min = 0x800;
    } else if ((s[0] & 0xf8) == 0xf0) {
        len = 4, c = s[0] & 0x07u, min = 0x10000;
    } else {
        return 0;
    }
    if (n < len)
        return 0;
    for (size_t i = 1; i < len; i++) {
        if ((s[i] & 0xc0) != 0x80)
            return 0;
        c = (c << 6) | (s[i] & 0x3fu);
    }
    if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff))
        return 0;
    *cp = c;
    return len;
}

bool st_utf8_valid(const char *s, size_t n) {
    while (n > 0) {
        uint32_t cp;
        size_t k = st_utf8_decode(s, n, &cp);
        if (k == 0)
            return false;
        s += k;
        n -= k;
    }
    return true;
}

void st_utf8_encode(st_buf *b, uint32_t cp) {
    if (cp < 0x80) {
        st_buf_ch(b, (char)cp);
    } else if (cp < 0x800) {
        st_buf_ch(b, (char)(0xc0 | (cp >> 6)));
        st_buf_ch(b, (char)(0x80 | (cp & 0x3f)));
    } else if (cp < 0x10000) {
        st_buf_ch(b, (char)(0xe0 | (cp >> 12)));
        st_buf_ch(b, (char)(0x80 | ((cp >> 6) & 0x3f)));
        st_buf_ch(b, (char)(0x80 | (cp & 0x3f)));
    } else {
        st_buf_ch(b, (char)(0xf0 | (cp >> 18)));
        st_buf_ch(b, (char)(0x80 | ((cp >> 12) & 0x3f)));
        st_buf_ch(b, (char)(0x80 | ((cp >> 6) & 0x3f)));
        st_buf_ch(b, (char)(0x80 | (cp & 0x3f)));
    }
}

void st_hex(const uint8_t *in, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = '\0';
}

bool st_is_hex(const char *s, size_t n) {
    if (strlen(s) != n)
        return false;
    return strspn(s, "0123456789abcdef") == n;
}

static const char b64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

char *st_base64_encode(const uint8_t *in, size_t n) {
    st_buf b = {0};
    st_buf_str(&b, "");
    for (size_t i = 0; i < n; i += 3) {
        size_t left = n - i;
        uint32_t v = (uint32_t)in[i] << 16;
        if (left > 1)
            v |= (uint32_t)in[i + 1] << 8;
        if (left > 2)
            v |= in[i + 2];
        st_buf_ch(&b, b64_chars[(v >> 18) & 63]);
        st_buf_ch(&b, b64_chars[(v >> 12) & 63]);
        st_buf_ch(&b, left > 1 ? b64_chars[(v >> 6) & 63] : '=');
        st_buf_ch(&b, left > 2 ? b64_chars[v & 63] : '=');
    }
    return b.p;
}

bool st_base64_decode(const char *in, uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t n = strlen(in), w = 0;
    if (n % 4 != 0)
        return false;
    for (size_t i = 0; i < n; i += 4) {
        size_t pad = 0;
        if (i + 4 == n && in[n - 1] == '=')
            pad = in[n - 2] == '=' ? 2 : 1;
        uint32_t v = 0;
        for (size_t j = 0; j < 4; j++) {
            uint32_t d = 0;
            if (j < 4 - pad) {
                const char *hit = in[i + j] ? strchr(b64_chars, in[i + j]) : NULL;
                if (!hit)
                    return false;
                d = (uint32_t)(hit - b64_chars);
            }
            v = (v << 6) | d;
        }
        if ((pad == 1 && (v & 0xff)) || (pad == 2 && (v & 0xffff)))
            return false;
        size_t bytes = 3 - pad;
        if (w + bytes > out_cap)
            return false;
        for (size_t j = 0; j < bytes; j++)
            out[w++] = (uint8_t)(v >> (16 - 8 * j));
    }
    *out_len = w;
    return true;
}

st_read_result st_read_file(const char *path, size_t max, st_buf *out, st_err *err) {
    /* O_NONBLOCK keeps a FIFO from hanging us before the file type is checked. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    struct stat sb;
    if (fd < 0 || fstat(fd, &sb) != 0) {
        st_err_set(err, "cannot open %s: %s", path, strerror(errno));
        if (fd >= 0)
            close(fd);
        return ST_READ_FAILED;
    }
    if (!S_ISREG(sb.st_mode)) {
        st_err_set(err, "%s is not a regular file", path);
        close(fd);
        return ST_READ_FAILED;
    }
    st_read_result result = ST_READ_OK;
    st_buf_str(out, "");
    char chunk[8192];
    for (;;) {
        ssize_t r = read(fd, chunk, sizeof chunk);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0) {
            st_err_set(err, "cannot read %s: %s", path, strerror(errno));
            result = ST_READ_FAILED;
            break;
        }
        if (r == 0)
            break;
        if ((size_t)r > max - out->len) {
            st_err_set(err, "%s is larger than %zu bytes", path, max);
            result = ST_READ_TOO_LARGE;
            break;
        }
        st_buf_add(out, chunk, (size_t)r);
    }
    close(fd);
    return result;
}

bool st_write_atomic(int dirfd, const char *name, const void *data, size_t n, mode_t mode,
                     st_err *err) {
    uint8_t rnd[8];
    char suffix[17];
    st_random(rnd, sizeof rnd);
    st_hex(rnd, sizeof rnd, suffix);
    char *tmp = st_asprintf(".stanch-tmp-%s", suffix);
    int fd = openat(dirfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        st_err_set(err, "cannot create a file for %s: %s", name, strerror(errno));
        free(tmp);
        return false;
    }
    const char *p = data;
    bool ok = true;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0) {
            ok = false;
            break;
        }
        p += w;
        n -= (size_t)w;
    }
    ok = ok && fsync(fd) == 0;
    int saved = errno;
    if (close(fd) != 0 && ok) {
        saved = errno;
        ok = false;
    }
    if (ok && renameat(dirfd, tmp, dirfd, name) != 0) {
        saved = errno;
        ok = false;
    }
    if (!ok) {
        st_err_set(err, "cannot write %s: %s", name, strerror(saved));
        unlinkat(dirfd, tmp, 0);
    } else {
        /* Makes the rename durable. Some file systems do not support it. */
        (void)fsync(dirfd);
    }
    free(tmp);
    return ok;
}

void st_print_escaped(const char *s, size_t n) {
    while (n > 0) {
        uint32_t cp;
        size_t k = st_utf8_decode(s, n, &cp);
        if (k == 0) {
            printf("\\x%02x", (unsigned)(uint8_t)*s);
            k = 1;
        } else if (cp == '\\' || cp == '"') {
            printf("\\%c", (char)cp);
        } else if (cp >= 0x20 && cp < 0x7f) {
            putchar((int)cp);
        } else {
            printf("\\u{%x}", (unsigned)cp);
        }
        s += k;
        n -= k;
    }
}

void st_wipe(void *p, size_t n) {
    volatile uint8_t *b = p;
    while (n > 0)
        b[--n] = 0;
}

char *st_resolve(const char *path) {
    char *real = realpath(path, NULL);
    if (real)
        return real;
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path)
        return st_strdup(path);
    char *parent = st_strndup(path, (size_t)(slash - path));
    char *up = st_resolve(parent);
    real = st_asprintf("%s%s", strcmp(up, "/") == 0 ? "" : up, slash);
    free(parent);
    free(up);
    return real;
}
