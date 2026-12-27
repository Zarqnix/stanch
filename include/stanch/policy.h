/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_POLICY_H
#define STANCH_POLICY_H

#include "stanch/json.h"
#include "stanch/util.h"

#define ST_POLICY_MAX ((size_t)256 * 1024)

/* Parses the strict TOML subset (tables, strings, booleans, string arrays). */
st_json *st_toml_parse(const char *s, size_t n, st_err *err);

typedef enum { ST_NET_NONE, ST_NET_ALLOW, ST_NET_ALLOWLIST } st_net_mode;
const char *st_net_mode_name(st_net_mode m);

/* The effective policy. Paths are absolute and normalized. */
typedef struct {
    bool workspace_writable;
    st_strv read;
    st_strv write;
    st_strv links; /* system links on the way to these: pairs of path and real path */
    st_strv env_templates;
    st_net_mode net;
    st_strv net_allow;
    st_strv env_pass;
} st_policy;

/* Restrictive defaults: no network, nothing beyond the workspace. */
void st_policy_init(st_policy *p, bool workspace_writable);
/* Applies a policy file. `home` expands a leading "~/". */
bool st_policy_load(st_policy *p, const char *path, const char *home, st_err *err);
bool st_policy_apply_toml(st_policy *p, const char *s, size_t n, const char *home, st_err *err);
/* Command-line overrides. Each replaces whatever the file said. */
bool st_policy_set_net(st_policy *p, const char *mode, st_err *err);
bool st_policy_set_net_allow(st_policy *p, const st_strv *hosts, st_err *err);
/* Call last: sorts the lists and checks that the settings are consistent. */
bool st_policy_finish(st_policy *p, st_err *err);
/* Call after that, just before the policy is used. Replaces each path by its real one.
 * Refuses links, unless they belong to the system: whoever can change a folder on the
 * way, such as the command of an earlier run, could lead the path anywhere. */
bool st_policy_resolve(st_policy *p, const char *home, st_err *err);
/* Resolves the links of the system in an absolute path. Refuses any other link, because a
 * command could have made it. `what` names the path in messages. */
char *st_real_path(const char *path, const char *what, st_err *err);
/* True if the command may see this environment variable. */
bool st_policy_env_allowed(const st_policy *p, const char *name);
/* SHA-256 of the canonical policy, independent of machine and user name. */
void st_policy_hash(const st_policy *p, const char *workspace, const char *home, char out[65]);
void st_policy_canonical(const st_policy *p, const char *workspace, const char *home, st_buf *out);
void st_policy_free(st_policy *p);

/* Splits "host,host" and validates and normalizes every entry. */
bool st_hosts_parse(const char *s, st_strv *out, st_err *err);

#endif
