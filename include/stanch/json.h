/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_JSON_H
#define STANCH_JSON_H

#include "stanch/util.h"

#define ST_JSON_MAX_DEPTH 8
#define ST_JSON_MAX_INT INT64_C(9007199254740991) /* 2^53 - 1 */

typedef enum { ST_NULL, ST_BOOL, ST_INT, ST_STR, ST_ARR, ST_OBJ } st_json_type;

typedef struct st_json st_json;
struct st_json {
    st_json_type type;
    bool boolean;
    int64_t integer;
    st_buf str;     /* ST_STR */
    st_json **item; /* ST_ARR and ST_OBJ values */
    st_buf *key;    /* ST_OBJ only, parallel to item */
    size_t n;
};

/* Strict parser: integers only, valid UTF-8, no duplicate keys, bounded depth. */
st_json *st_json_parse(const char *s, size_t n, st_err *err);
void st_json_free(st_json *v);

st_json *st_json_new(st_json_type type);
st_json *st_json_int(int64_t v);
st_json *st_json_str(const char *s);
st_json *st_json_str_or_null(const char *s);
st_json *st_json_strv(const st_strv *l);
/* Both take ownership of `v`. st_json_set assumes the key is not present. */
void st_json_push(st_json *arr, st_json *v);
void st_json_set(st_json *obj, const char *key, st_json *v);
void st_json_set_n(st_json *obj, const char *key, size_t key_len, st_json *v);

st_json *st_json_get(const st_json *obj, const char *key);
st_json *st_json_get_n(const st_json *obj, const char *key, size_t key_len);
/* The string, or NULL if `v` is not a string or contains a NUL character. */
const char *st_json_cstr(const st_json *v);

/* RFC 8785 serialization. `skip` names one top-level key to leave out, or NULL. */
void st_jcs_write(const st_json *v, const char *skip, st_buf *out);

#endif
