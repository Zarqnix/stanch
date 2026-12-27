/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/policy.h"
#include "src/crypto/crypto.h"

#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Built-in rules (DESIGN.md section 6.0). They are part of the policy hash, so
 * a Stanch version that changes them produces a different hash. */
static const char *const workspace_protected[] = {".claude",
                                                  ".claude/settings.json",
                                                  ".claude/settings.local.json",
                                                  ".git",
                                                  ".git/commondir",
                                                  ".git/config",
                                                  ".git/config.worktree",
                                                  ".git/hooks",
                                                  ".git/info",
                                                  ".git/modules",
                                                  ".git/worktrees",
                                                  ".idea",
                                                  ".mcp.json",
                                                  ".stanch",
                                                  ".vscode",
                                                  "stanch.toml",
                                                  "stanch_receipt.json",
                                                  NULL};
static const char *const unreadable_names[] = {".env", ".env.*", NULL};
static const char *const unreadable_home[] = {
    ".aws", ".config/stanch", ".gnupg", ".kube", ".ssh", "Library/Application Support/stanch",
    NULL};
static const char *const env_default[] = {"COLORTERM", "HOME",    "LANG", "LC_ALL",
                                          "LC_CTYPE",  "LOGNAME", "PATH", "SHELL",
                                          "TERM",      "TZ",      "USER", NULL};

const char *st_net_mode_name(st_net_mode m) {
    return m == ST_NET_NONE ? "none" : m == ST_NET_ALLOW ? "allow" : "allowlist";
}

void st_policy_init(st_policy *p, bool workspace_writable) {
    *p = (st_policy){.workspace_writable = workspace_writable, .net = ST_NET_NONE};
}

void st_policy_free(st_policy *p) {
    st_strv_free(&p->read);
    st_strv_free(&p->write);
    st_strv_free(&p->links);
    st_strv_free(&p->env_templates);
    st_strv_free(&p->net_allow);
    st_strv_free(&p->env_pass);
}

/* True if `path` is `dir` or lies beneath it. */
static bool within(const char *path, const char *dir) {
    size_t n = strlen(dir);
    return strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

/* False if the path would open the home directory or something secret in it. `shown` is
 * how the user wrote it. */
static bool is_narrow(const char *path, const char *shown, const char *home, st_err *err) {
    if (path[0] == '\0' || strcmp(path, "/") == 0 || strcmp(path, home) == 0) {
        st_err_set(err, "policy path \"%.200s\" is too broad", shown);
        return false;
    }
    for (size_t i = 0; unreadable_home[i]; i++) {
        char *secret = st_asprintf("%s/%s", home, unreadable_home[i]);
        const bool exposed = within(path, secret) || within(secret, path);
        free(secret);
        if (exposed) {
            st_err_set(err, "policy path \"%.200s\" would expose the protected path ~/%s", shown,
                       unreadable_home[i]);
            return false;
        }
    }
    return true;
}

/* Expands "~/", then rejects anything that is not a plain absolute path. */
static char *normalize_path(const char *in, const char *home, st_err *err) {
    char *full;
    if (strncmp(in, "~/", 2) == 0)
        full = st_asprintf("%s/%s", home, in + 2);
    else if (in[0] == '/')
        full = st_strdup(in);
    else {
        st_err_set(err, "policy path \"%.200s\" must start with \"/\" or \"~/\"", in);
        return NULL;
    }
    st_buf out = {0};
    st_buf_str(&out, "");
    const char *p = full;
    bool ok = true;
    while (*p) {
        while (*p == '/')
            p++;
        size_t n = strcspn(p, "/");
        if (n == 0 || (n == 1 && p[0] == '.')) {
            p += n;
            continue;
        }
        if (n == 2 && p[0] == '.' && p[1] == '.') {
            st_err_set(err, "policy path \"%.200s\" must not contain \"..\"", in);
            ok = false;
            break;
        }
        st_buf_ch(&out, '/');
        st_buf_add(&out, p, n);
        p += n;
    }
    free(full);
    ok = ok && is_narrow(out.p, in, home, err);
    if (!ok) {
        st_buf_free(&out);
        return NULL;
    }
    return out.p;
}

/* Lowercase host name with an optional port. No wildcards and no addresses. */
static char *normalize_host(const char *in, size_t n, st_err *err) {
    char *s = st_strndup(in, n);
    char *host = st_strdup(s);
    char *port = strchr(host, ':');
    bool ok = true;
    long port_num = 443;
    if (port) {
        *port++ = '\0';
        size_t digits = strspn(port, "0123456789");
        ok = digits > 0 && digits <= 5 && port[digits] == '\0' && port[0] != '0';
        port_num = ok ? strtol(port, NULL, 10) : 0;
        ok = ok && port_num <= 65535;
    }
    size_t len = strlen(host), label = 0;
    bool numeric = true; /* whether the last label is all digits */
    ok = ok && len > 0 && len <= 253;
    for (size_t i = 0; ok && i <= len; i++) {
        char c = host[i];
        if (c == '.' || c == '\0') {
            ok = label > 0 && label <= 63 && host[i - 1] != '-';
            label = 0;
            if (c == '.')
                numeric = true;
            continue;
        }
        if (c >= 'A' && c <= 'Z')
            host[i] = c = (char)(c - 'A' + 'a');
        bool digit = c >= '0' && c <= '9';
        ok = digit || (c >= 'a' && c <= 'z') || (c == '-' && label > 0);
        numeric = numeric && digit;
        label++;
    }
    char *out = NULL;
    if (!ok || numeric)
        st_err_set(err, "\"%.200s\" is not a valid host name (use name or name:port)", s);
    else if (port_num == 443)
        out = st_strdup(host);
    else
        out = st_asprintf("%s:%ld", host, port_num);
    free(host);
    free(s);
    return out;
}

static bool add_host(st_strv *out, const char *s, size_t n, st_err *err) {
    char *h = normalize_host(s, n, err);
    if (!h)
        return false;
    st_strv_take(out, h);
    return true;
}

bool st_hosts_parse(const char *s, st_strv *out, st_err *err) {
    for (;;) {
        size_t n = strcspn(s, ",");
        if (!add_host(out, s, n, err))
            return false;
        if (!s[n])
            return true;
        s += n + 1;
    }
}

bool st_policy_set_net(st_policy *p, const char *mode, st_err *err) {
    for (int m = ST_NET_NONE; m <= ST_NET_ALLOWLIST; m++) {
        if (strcmp(mode, st_net_mode_name((st_net_mode)m)) == 0) {
            p->net = (st_net_mode)m;
            if (p->net != ST_NET_ALLOWLIST)
                st_strv_free(&p->net_allow);
            return true;
        }
    }
    st_err_set(err, "unknown network mode \"%.100s\"", mode);
    return false;
}

bool st_policy_set_net_allow(st_policy *p, const st_strv *hosts, st_err *err) {
    st_strv_free(&p->net_allow);
    p->net = ST_NET_ALLOWLIST;
    for (size_t i = 0; i < hosts->n; i++)
        if (!st_hosts_parse(hosts->v[i], &p->net_allow, err))
            return false;
    return true;
}

static bool add_path(st_strv *out, const char *s, const char *home, st_err *err) {
    char *path = normalize_path(s, home, err);
    if (!path)
        return false;
    st_strv_take(out, path);
    return true;
}

static bool add_template(st_strv *out, const char *s, const char *home, st_err *err) {
    (void)home;
    /* Exact names only: ".env" itself can never be unlocked. */
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
    if (strncmp(s, ".env.", 5) != 0 || !s[5] || s[strspn(s, chars)]) {
        st_err_set(err, "\"%.100s\" is not an exact .env.<name> file name", s);
        return false;
    }
    st_strv_add(out, s);
    return true;
}

static bool add_net_host(st_strv *out, const char *s, const char *home, st_err *err) {
    (void)home;
    return add_host(out, s, strlen(s), err);
}

static bool add_env(st_strv *out, const char *s, const char *home, st_err *err) {
    (void)home;
    static const char chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789";
    if (!s[0] || (s[0] >= '0' && s[0] <= '9') || s[strspn(s, chars)]) {
        st_err_set(err, "\"%.100s\" is not a valid environment variable name", s);
        return false;
    }
    st_strv_add(out, s);
    return true;
}

bool st_policy_apply_toml(st_policy *p, const char *s, size_t n, const char *home, st_err *err) {
    st_json *doc = st_toml_parse(s, n, err);
    if (!doc)
        return false;
    const struct {
        const char *table, *key;
        st_strv *list;
        bool (*add)(st_strv *, const char *, const char *, st_err *);
    } fields[] = {
        {"filesystem", "read", &p->read, add_path},
        {"filesystem", "write", &p->write, add_path},
        {"filesystem", "allow_env_templates", &p->env_templates, add_template},
        {"network", "allow", &p->net_allow, add_net_host},
        {"network", "mode", NULL, NULL},
        {"environment", "pass", &p->env_pass, add_env},
    };
    const size_t n_fields = sizeof fields / sizeof *fields;
    bool ok = true, has_hosts = false, has_mode = false;
    for (size_t t = 0; ok && t < doc->n; t++) {
        const st_json *table = doc->item[t];
        const char *tname = doc->key[t].p;
        if (table->type != ST_OBJ) {
            st_err_set(err, "policy: unknown setting \"%.100s\"", tname);
            ok = false;
            break;
        }
        for (size_t f = 0; f < n_fields; f++)
            if (strcmp(fields[f].table, tname) == 0)
                goto known_table;
        st_err_set(err, "policy: unknown table [%.100s]", tname);
        ok = false;
        break;
    known_table:
        for (size_t k = 0; ok && k < table->n; k++) {
            const st_json *v = table->item[k];
            const char *kname = table->key[k].p;
            size_t f = 0;
            while (f < n_fields &&
                   (strcmp(fields[f].table, tname) != 0 || strcmp(fields[f].key, kname) != 0))
                f++;
            if (f == n_fields) {
                st_err_set(err, "policy: unknown setting \"%.100s\" in [%s]", kname, tname);
                ok = false;
            } else if (!fields[f].add) { /* network.mode */
                ok = v->type == ST_STR && st_policy_set_net(p, v->str.p, err);
                if (v->type != ST_STR)
                    st_err_set(err, "policy: network.mode must be a string");
                has_mode = true;
            } else if (v->type != ST_ARR) {
                st_err_set(err, "policy: %s.%s must be an array of strings", tname, kname);
                ok = false;
            } else {
                has_hosts = has_hosts || fields[f].list == &p->net_allow;
                for (size_t i = 0; ok && i < v->n; i++)
                    ok = fields[f].add(fields[f].list, v->item[i]->str.p, home, err);
            }
        }
    }
    if (ok && has_hosts && (!has_mode || p->net != ST_NET_ALLOWLIST)) {
        st_err_set(err, "policy: network.allow requires mode = \"allowlist\"");
        ok = false;
    }
    st_json_free(doc);
    return ok;
}

bool st_policy_load(st_policy *p, const char *path, const char *home, st_err *err) {
    st_buf b = {0};
    bool ok = st_read_file(path, ST_POLICY_MAX, &b, err) == ST_READ_OK &&
              st_policy_apply_toml(p, b.p, b.len, home, err);
    st_buf_free(&b);
    return ok;
}

bool st_policy_finish(st_policy *p, st_err *err) {
    if (p->net == ST_NET_ALLOWLIST && p->net_allow.n == 0) {
        st_err_set(err, "network mode \"allowlist\" needs at least one host");
        return false;
    }
    if (!p->workspace_writable && p->write.n > 0) {
        st_err_set(err, "extra writable paths are not available for MCP servers");
        return false;
    }
    st_strv_sort_unique(&p->read);
    st_strv_sort_unique(&p->write);
    st_strv_sort_unique(&p->env_templates);
    st_strv_sort_unique(&p->net_allow);
    st_strv_sort_unique(&p->env_pass);
    return true;
}

/* A link that nobody but root can have put there. As root, there is no telling. */
static bool is_system_link(const char *link, const char *folder) {
    struct stat a, b;
    return geteuid() != 0 && lstat(link, &a) == 0 && a.st_uid == 0 &&
           lstat(folder[0] ? folder : "/", &b) == 0 && b.st_uid == 0;
}

char *st_real_path(const char *path, const char *what, st_err *err) {
    st_buf at = {0}; /* the way so far, without links */
    char *rest = st_strdup(path), target[4096];
    int links = 0;
    bool ok = true;
    st_buf_str(&at, "");
    /* Each part is looked at once. Between two looks, a command could replace it. */
    for (size_t i = strspn(rest, "/"); ok && rest[i]; i += strspn(rest + i, "/")) {
        const size_t n = strcspn(rest + i, "/"), before = at.len;
        const char *part = rest + i;
        i += n;
        if (n == 1 && part[0] == '.')
            continue;
        if (n == 2 && part[0] == '.' && part[1] == '.') {
            const char *slash = strrchr(at.p, '/');
            at.len = slash ? (size_t)(slash - at.p) : 0;
            at.p[at.len] = '\0';
            continue;
        }
        st_buf_ch(&at, '/');
        st_buf_add(&at, part, n);
        struct stat sb;
        if (lstat(at.p, &sb) != 0 || !S_ISLNK(sb.st_mode))
            continue;
        char *folder = st_strndup(at.p, before);
        const ssize_t len = ++links <= 40 && is_system_link(at.p, folder)
                                ? readlink(at.p, target, sizeof target - 1)
                                : -1;
        free(folder);
        ok = len > 0;
        if (!ok)
            break;
        target[len] = '\0';
        char *next = st_asprintf("%s%s", target, rest + i);
        free(rest);
        rest = next;
        i = 0;
        at.len = target[0] == '/' ? 0 : before;
        at.p[at.len] = '\0';
    }
    /* On macOS, the same file can be written in several ways, such as in capitals. */
    char *real = st_resolve(ok ? at.p : path);
    if (!ok)
        st_err_set(err,
                   "%s \"%.200s\" goes through the link %.200s, which a command could point "
                   "elsewhere. Write the real path instead: %.200s",
                   what, path, at.p, real);
    else if (strcmp(real, at.p) != 0)
        st_err_set(err, "%s \"%.200s\" must be written as %.200s", what, path, real);
    ok = ok && strcmp(real, at.p) == 0;
    free(real);
    free(rest);
    if (ok)
        return at.p;
    st_buf_free(&at);
    return NULL;
}

static bool resolve_paths(st_strv *paths, st_strv *links, const char *home, st_err *err) {
    for (size_t i = 0; i < paths->n; i++) {
        const char *path = paths->v[i];
        char *real = st_real_path(path, "policy path", err);
        if (!real || !is_narrow(real, path, home, err)) {
            free(real);
            return false;
        }
        if (strcmp(real, path) != 0) {
            st_strv_add(links, path);
            st_strv_add(links, real);
        }
        free(paths->v[i]);
        paths->v[i] = real;
    }
    st_strv_sort_unique(paths);
    return true;
}

bool st_policy_resolve(st_policy *p, const char *home, st_err *err) {
    return resolve_paths(&p->read, &p->links, home, err) &&
           resolve_paths(&p->write, &p->links, home, err);
}

bool st_policy_env_allowed(const st_policy *p, const char *name) {
    for (size_t i = 0; env_default[i]; i++)
        if (strcmp(env_default[i], name) == 0)
            return true;
    return st_strv_has(&p->env_pass, name);
}

static st_json *builtin(const char *const *names, const char *prefix) {
    st_json *a = st_json_new(ST_ARR);
    for (; *names; names++) {
        char *s = st_asprintf("%s%s", prefix, *names);
        st_json_push(a, st_json_str(s));
        free(s);
    }
    return a;
}

/* Replaces the machine-specific part of a path with a fixed token. */
static st_json *portable_paths(const st_strv *l, const char *workspace, const char *home) {
    st_strv out = {0};
    for (size_t i = 0; i < l->n; i++) {
        const char *s = l->v[i];
        if (within(s, workspace))
            st_strv_take(&out, st_asprintf("$WORKSPACE%s", s + strlen(workspace)));
        else if (within(s, home))
            st_strv_take(&out, st_asprintf("$HOME%s", s + strlen(home)));
        else
            st_strv_add(&out, s);
    }
    st_strv_sort_unique(&out);
    st_json *a = st_json_strv(&out);
    st_strv_free(&out);
    return a;
}

void st_policy_canonical(const st_policy *p, const char *workspace, const char *home, st_buf *out) {
    st_json *fs = st_json_new(ST_OBJ), *net = st_json_new(ST_OBJ), *env = st_json_new(ST_OBJ);
    st_json_set(fs, "workspace", st_json_str(p->workspace_writable ? "read-write" : "read-only"));
    st_json_set(fs, "read", portable_paths(&p->read, workspace, home));
    st_json_set(fs, "write", portable_paths(&p->write, workspace, home));
    st_json_set(fs, "allow_env_templates", st_json_strv(&p->env_templates));
    st_json_set(fs, "write_protected", builtin(workspace_protected, "$WORKSPACE/"));
    st_json_set(fs, "unreadable_names", builtin(unreadable_names, ""));
    st_json_set(fs, "unreadable_paths", builtin(unreadable_home, "$HOME/"));
    st_json_set(net, "mode", st_json_str(st_net_mode_name(p->net)));
    st_json_set(net, "allow", st_json_strv(&p->net_allow));
    st_json_set(env, "default", builtin(env_default, ""));
    st_json_set(env, "pass", st_json_strv(&p->env_pass));
    st_json *doc = st_json_new(ST_OBJ);
    st_json_set(doc, "policy_version", st_json_int(1));
    st_json_set(doc, "filesystem", fs);
    st_json_set(doc, "network", net);
    st_json_set(doc, "environment", env);
    st_jcs_write(doc, NULL, out);
    st_json_free(doc);
}

void st_policy_hash(const st_policy *p, const char *workspace, const char *home, char out[65]) {
    st_buf b = {0};
    st_policy_canonical(p, workspace, home, &b);
    st_sha256_hex(b.p, b.len, out);
    st_buf_free(&b);
}
