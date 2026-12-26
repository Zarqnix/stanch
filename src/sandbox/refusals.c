/* SPDX-License-Identifier: Apache-2.0 */
#include "refusals.h"
#include "stanch/json.h"

#include <stdlib.h>
#include <string.h>

#define MAX_LINE ((size_t)64 * 1024)

/* macOS reports a repeated refusal once, then "<n> duplicate report(s) for ..."
 * where n leaves out the first. Returns how many refusals a message stands for. */
static int64_t weight(const char *msg) {
    int64_t n = 0;
    const char *p = msg;
    for (; *p >= '0' && *p <= '9'; p++) {
        if (n > INT64_C(1000000000))
            return 0;
        n = n * 10 + (*p - '0');
    }
    if (p == msg)
        return strncmp(msg, "Sandbox: ", 9) == 0 ? 1 : 0;
    return strncmp(p, " duplicate report", 17) == 0 ? n : 0;
}

static struct st_refusal_event *find(const st_refusal_seen *s, int64_t when, int64_t thread) {
    uint64_t h = ((uint64_t)when ^ (uint64_t)thread << 40) * UINT64_C(0x9e3779b97f4a7c15);
    size_t i = (size_t)(h >> 32) & (s->room - 1);
    while (s->slot[i].used && (s->slot[i].when != when || s->slot[i].thread != thread))
        i = (i + 1) & (s->room - 1);
    return &s->slot[i];
}

/* Remembers an event. False if it was there already. One thread cannot report two
 * refusals at the same instant. If it ever did, the count would only be lower. */
static bool is_new(st_refusal_seen *s, int64_t when, int64_t thread) {
    if (2 * (s->n + 1) > s->room) {
        st_refusal_seen bigger = {.n = s->n, .room = s->room ? 2 * s->room : 256};
        bigger.slot = st_calloc(bigger.room, sizeof *bigger.slot);
        for (size_t i = 0; i < s->room; i++)
            if (s->slot[i].used)
                *find(&bigger, s->slot[i].when, s->slot[i].thread) = s->slot[i];
        free(s->slot);
        *s = bigger;
    }
    struct st_refusal_event *e = find(s, when, thread);
    if (e->used)
        return false;
    *e = (struct st_refusal_event){.when = when, .thread = thread, .used = true};
    s->n++;
    return true;
}

void st_refusal_reader_free(st_refusal_reader *r) {
    st_buf_free(&r->line);
    free(r->seen.slot);
    *r = (st_refusal_reader){0};
}

void st_refusal_line(st_refusal_tally *t, st_refusal_seen *seen, const st_refusal_filter *f,
                     const char *line, size_t n) {
    static const char kext[] = "/Sandbox";
    st_err err;
    st_json *doc = n ? st_json_parse(line, n, &err) : NULL;
    if (!doc)
        return; /* a heading, or something newer than this parser */
    const st_json *when = doc->type == ST_OBJ ? st_json_get(doc, "machTimestamp") : NULL;
    const char *msg = NULL, *process = NULL, *sender = NULL;
    if (when && when->type == ST_INT) {
        const st_json *v;
        msg = (v = st_json_get(doc, "eventMessage")) ? st_json_cstr(v) : NULL;
        process = (v = st_json_get(doc, "processImagePath")) ? st_json_cstr(v) : NULL;
        sender = (v = st_json_get(doc, "senderImagePath")) ? st_json_cstr(v) : NULL;
    }
    /* Only the kernel's sandbox can add to the count. Programs can log text
     * that looks the same, but not under this name. */
    bool genuine = msg && process && sender && strcmp(process, "/kernel") == 0 &&
                   strlen(sender) >= sizeof kext - 1 &&
                   strcmp(sender + strlen(sender) - (sizeof kext - 1), kext) == 0 &&
                   strstr(msg, f->tag) != NULL;
    if (genuine) {
        const char *own = strstr(msg, f->token);
        if (own) {
            const char *digit = own + strlen(f->token);
            if (digit[0] == '.' && digit[1] >= '0' && digit[1] < '0' + ST_MARKERS)
                t->marker[digit[1] - '0'] = true;
        } else if (when->integer >= f->since) {
            const st_json *thread = st_json_get(doc, "threadID");
            const int64_t w = weight(msg);
            if (w > 0 &&
                is_new(seen, when->integer, thread && thread->type == ST_INT ? thread->integer : 0))
                t->count += w;
        }
    }
    st_json_free(doc);
}

void st_refusal_feed(st_refusal_reader *r, st_refusal_tally *t, const st_refusal_filter *f,
                     const char *data, size_t n) {
    while (n > 0) {
        const char *nl = memchr(data, '\n', n);
        size_t part = nl ? (size_t)(nl - data) : n;
        if (r->line.len + part > MAX_LINE)
            r->skipping = true;
        if (!r->skipping)
            st_buf_add(&r->line, data, part);
        if (!nl)
            return;
        if (!r->skipping)
            st_refusal_line(t, &r->seen, f, r->line.p, r->line.len);
        r->line.len = 0;
        r->skipping = false;
        data += part + 1;
        n -= part + 1;
    }
}

int st_refusal_markers(const st_refusal_tally *t) {
    int n = 0;
    for (int i = 0; i < ST_MARKERS; i++)
        n += t->marker[i];
    return n;
}

int64_t st_refusal_minimum(const st_refusal_tally *a, const st_refusal_tally *b) {
    int64_t min = -1;
    if (st_refusal_markers(a) > 0)
        min = a->count;
    if (st_refusal_markers(b) > 0 && b->count > min)
        min = b->count;
    return min;
}
