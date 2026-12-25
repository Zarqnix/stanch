/* SPDX-License-Identifier: Apache-2.0 */
/* The plan as bytes: for each list its length, then its entries, all ending in
 * NUL. Paths need not be valid UTF-8, so this is not JSON. */
#include "linux.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ENTRIES 1000000L

static void lists(st_plan *p, st_strv *out[8]) {
    out[0] = &p->read;
    out[1] = &p->write;
    out[2] = &p->links;
    out[3] = &p->shields;
    out[4] = &p->hidden;
    out[5] = &p->env;
    out[6] = &p->command;
    out[7] = &p->settings;
}

static void add_string(st_buf *b, const char *s) {
    st_buf_add(b, s, strlen(s) + 1);
}

void st_plan_write(const st_plan *p, st_buf *out) {
    st_plan copy = *p;
    st_strv *l[8];
    lists(&copy, l);
    add_string(out, p->no_network ? "1" : "0");
    add_string(out, p->count ? "1" : "0");
    for (size_t i = 0; i < 8; i++) {
        char n[24];
        snprintf(n, sizeof n, "%zu", l[i]->n);
        add_string(out, n);
        for (size_t k = 0; k < l[i]->n; k++)
            add_string(out, l[i]->v[k]);
    }
}

/* The next string, or NULL at the end. */
static const char *next(const char **p, const char *end) {
    const char *s = *p, *nul = s < end ? memchr(s, 0, (size_t)(end - s)) : NULL;
    if (!nul)
        return NULL;
    *p = nul + 1;
    return s;
}

static bool next_flag(const char **p, const char *end, bool *out) {
    const char *s = next(p, end);
    *out = s && strcmp(s, "1") == 0;
    return s && (*out || strcmp(s, "0") == 0);
}

/* A number exactly as st_plan_write() writes it, or -1. */
static long next_count(const char **p, const char *end) {
    const char *s = next(p, end);
    long n = 0;
    if (!s || !s[0] || (s[0] == '0' && s[1]))
        return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || n > MAX_ENTRIES)
            return -1;
        n = n * 10 + (*s - '0');
    }
    return n <= MAX_ENTRIES ? n : -1;
}

bool st_plan_read(const char *data, size_t n, st_plan *out) {
    const char *p = data, *end = data + n;
    st_strv *l[8];
    *out = (st_plan){0};
    lists(out, l);
    bool ok = next_flag(&p, end, &out->no_network) && next_flag(&p, end, &out->count);
    for (size_t i = 0; ok && i < 8; i++) {
        long left = next_count(&p, end);
        ok = left >= 0;
        for (; ok && left > 0; left--) {
            const char *s = next(&p, end);
            ok = s != NULL;
            if (ok)
                st_strv_add(l[i], s);
        }
    }
    ok = ok && p == end && out->settings.n == 4 && out->command.n > 0 && out->links.n % 2 == 0;
    if (!ok)
        st_plan_free(out);
    return ok;
}

void st_plan_free(st_plan *p) {
    st_strv *l[8];
    lists(p, l);
    for (size_t i = 0; i < 8; i++)
        st_strv_free(l[i]);
}
