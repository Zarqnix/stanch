/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/policy.h"
#include "test.h"

#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

#define HOME "/home/u"

static bool load(const char *toml, st_policy *p) {
    st_err err;
    st_policy_init(p, true);
    bool ok = st_policy_apply_toml(p, toml, strlen(toml), HOME, &err) && st_policy_finish(p, &err);
    if (!ok)
        CHECK(err.msg[0] != '\0');
    return ok;
}

static bool accepts(const char *toml) {
    st_policy p;
    bool ok = load(toml, &p);
    st_policy_free(&p);
    return ok;
}

static bool host_ok(const char *h, const char *want) {
    st_strv l = {0};
    bool ok = st_hosts_parse(h, &l, NULL);
    if (ok && want)
        CHECK_STR(l.v[0], want);
    st_strv_free(&l);
    return ok;
}

static void test_toml(void) {
    static const char full[] = "# comment\r\n"
                               "[filesystem]\n"
                               "read = [\"~/.config/tool\", '/opt//x/./y/']  # trailing\n"
                               "write = [\n  \"~/.claude\", # one\n  \"~/.claude\",\n]\n"
                               "allow_env_templates = [\".env.example\"]\n\n"
                               "[ network ]\n"
                               "mode = \"allowlist\"\n"
                               "allow = [\"API.Example.com:443\", \"a.example:8443\"]\n"
                               "[environment]\npass = [\"API_KEY\"]";
    st_policy p;
    CHECK(load(full, &p));
    CHECK(p.read.n == 2 && p.write.n == 1 && p.env_pass.n == 1 && p.env_templates.n == 1);
    if (p.read.n == 2 && p.write.n == 1 && p.net_allow.n == 2) {
        CHECK_STR(p.read.v[0], "/home/u/.config/tool");
        CHECK_STR(p.read.v[1], "/opt/x/y");
        CHECK_STR(p.write.v[0], "/home/u/.claude");
        CHECK_STR(p.net_allow.v[0], "a.example:8443");
        CHECK_STR(p.net_allow.v[1], "api.example.com");
    }
    CHECK(p.net == ST_NET_ALLOWLIST);
    st_policy_free(&p);

    st_err err;
    static const char values[] = "a = true\nb = false\nc = \"\\u00e9\\n\\\"\"";
    st_json *j = st_toml_parse(values, sizeof values - 1, &err);
    CHECK(j && st_json_get(j, "a")->boolean && !st_json_get(j, "b")->boolean);
    if (j)
        CHECK_STR(st_json_cstr(st_json_get(j, "c")), "\xc3\xa9\n\"");
    st_json_free(j);
    static const char *const bad[] = {"a",
                                      "a =",
                                      "a = 1",
                                      "a = 1.5",
                                      "= \"x\"",
                                      "a = \"x",
                                      "a = \"\"\"x\"\"\"",
                                      "a = \"\\q\"",
                                      "a = \"\\u00\"",
                                      "a = \"\\ud800\"",
                                      "a = [1]",
                                      "a = [\"x\" \"y\"]",
                                      "a = [\"x\"",
                                      "a = true x",
                                      "a = true\na = true",
                                      "[t]\n[t]",
                                      "[t",
                                      "[[t]]",
                                      "[a.b]",
                                      "a.b = true",
                                      "a = {}",
                                      "[t] x",
                                      "a = \"\n\"",
                                      "a = \"\xff\"",
                                      "a = truefalse",
                                      "# \x01",
                                      "a = \"\\u0000\"",
                                      "\"a\" = true",
                                      "a = [[\"x\"]]",
                                      "a = 'x\\'y'"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        j = st_toml_parse(bad[i], strlen(bad[i]), &err);
        if (j)
            fprintf(stderr, "accepted: %s\n", bad[i]);
        CHECK(j == NULL);
        st_json_free(j);
    }
}

static void test_rules(void) {
    CHECK(accepts(""));
    CHECK(accepts("[network]\nmode = \"allow\""));
    static const char *const bad[] = {
        "x = \"y\"",
        "[other]",
        "[filesystem]\nexec = []",
        "[filesystem]\nread = \"/x\"",
        "[filesystem]\nread = [\"relative\"]",
        "[filesystem]\nread = [\"/\"]",
        "[filesystem]\nread = [\"~/\"]",
        "[filesystem]\nread = [\"/home/u/\"]",
        "[filesystem]\nread = [\"/home\"]", /* contains protected paths */
        "[filesystem]\nread = [\"~/.ssh\"]",
        "[filesystem]\nread = [\"~/.ssh/id\"]",
        "[filesystem]\nread = [\"~/.config\"]", /* contains the signing key */
        "[filesystem]\nread = [\"~/x/../.ssh\"]",
        "[filesystem]\nread = [\"~/.//ssh/../.ssh\"]",
        "[filesystem]\nwrite = [\"/home/u/./.aws\"]",
        "[filesystem]\nallow_env_templates = [\".env\"]",
        "[filesystem]\nallow_env_templates = [\".env.*\"]",
        "[filesystem]\nallow_env_templates = [\".env.\"]",
        "[filesystem]\nallow_env_templates = [\"a/.env.x\"]",
        "[network]\nmode = \"open\"",
        "[network]\nmode = true",
        "[network]\nmode = \"allowlist\"",
        "[network]\nmode = \"none\"\nallow = [\"a.example\"]",
        "[network]\nallow = [\"a.example\"]\nmode = \"none\"",
        "[network]\nallow = [\"a.example\"]",
        "[network]\nmode = \"allowlist\"\nallow = [\"*.example\"]",
        "[environment]\npass = [\"A=B\"]",
        "[environment]\npass = [\"1A\"]",
        "[environment]\npass = [\"\"]",
    };
    for (size_t i = 0; i < sizeof bad / sizeof *bad; i++) {
        if (accepts(bad[i]))
            fprintf(stderr, "accepted: %s\n", bad[i]);
        CHECK(!accepts(bad[i]));
    }
    /* Only the exact protected names count, not anything that shares a prefix. */
    CHECK(accepts("[filesystem]\nread = [\"~/.sshfoo\"]"));

    CHECK(host_ok("example.com", "example.com"));
    CHECK(host_ok("Example.COM:443", "example.com"));
    CHECK(host_ok("a-b.example:80", "a-b.example:80"));
    CHECK(host_ok("localhost", "localhost"));
    static const char *const bad_hosts[] = {
        "",    "a,,b",    "a..b", ".a",  "a.",    "-a.b",     "a-.b",     "a_b", "a b",   "1.2.3.4",
        "a:0", "a:65536", "a:",   "a:b", "a:080", "[::1]:80", "http://a", "a/b", "a:1:2", "*"};
    for (size_t i = 0; i < sizeof bad_hosts / sizeof *bad_hosts; i++) {
        if (host_ok(bad_hosts[i], NULL))
            fprintf(stderr, "accepted host: %s\n", bad_hosts[i]);
        CHECK(!host_ok(bad_hosts[i], NULL));
    }
}

static void hash_of(const char *toml, const char *home, const char *ws, char out[65]) {
    st_policy p;
    st_err err;
    st_policy_init(&p, true);
    CHECK(st_policy_apply_toml(&p, toml, strlen(toml), home, &err) && st_policy_finish(&p, &err));
    st_policy_hash(&p, ws, home, out);
    st_policy_free(&p);
}

static void test_hash(void) {
    char a[65], b[65];
    const char *t = "[filesystem]\nread = [\"~/b\", \"~/a\"]";
    hash_of(t, "/home/u", "/home/u/w", a);
    hash_of("[filesystem]\nread = [\"~/a\", \"~/b\", \"~/a\"]", "/Users/v", "/srv/w", b);
    CHECK_STR(a, b); /* order, repeats, user and location do not matter */
    hash_of("[filesystem]\nread = [\"~/a\"]", "/home/u", "/home/u/w", b);
    CHECK(strcmp(a, b) != 0);

    st_policy p;
    st_buf doc = {0};
    st_policy_init(&p, false);
    st_policy_canonical(&p, "/home/u/w", "/home/u", &doc);
    CHECK(strstr(doc.p, "/home/u") == NULL && strstr(doc.p, "\"workspace\":\"read-only\"") != NULL);
    st_buf_free(&doc);
    st_strv_add(&p.write, "/x");
    CHECK(!st_policy_finish(&p, NULL)); /* MCP servers cannot gain write access */
    st_policy_free(&p);

    /* The command line replaces the file's network settings completely. */
    st_strv hosts = {0};
    st_strv_add(&hosts, "b.example,a.example");
    CHECK(load("[network]\nmode = \"allowlist\"\nallow = [\"old.example\"]", &p));
    CHECK(st_policy_set_net_allow(&p, &hosts, NULL) && st_policy_finish(&p, NULL));
    CHECK(p.net_allow.n == 2 && !st_strv_has(&p.net_allow, "old.example"));
    CHECK(st_policy_set_net(&p, "none", NULL) && p.net == ST_NET_NONE && p.net_allow.n == 0);
    st_strv_free(&hosts);
    st_policy_free(&p);
    CHECK(!st_policy_load(&p, "/nonexistent", HOME, NULL));
}

/* Applies `[filesystem] write = ["<path>"]`, and returns what it comes down to, or the
 * message. */
static char *resolved(const char *path, const char *home) {
    st_policy p;
    st_err err = {{0}};
    st_policy_init(&p, true);
    char *toml = st_asprintf("[filesystem]\nwrite = [\"%s\"]\n", path);
    const bool ok = st_policy_apply_toml(&p, toml, strlen(toml), home, &err) &&
                    st_policy_finish(&p, &err) && st_policy_resolve(&p, home, &err);
    char *result = st_strdup(ok ? p.write.v[0] : err.msg);
    CHECK(!ok || (p.write.n == 1 && p.links.n % 2 == 0));
    free(toml);
    st_policy_free(&p);
    return result;
}

static void test_links(void) {
    char made[] = "/tmp/stanch-unit-XXXXXX";
    CHECK(mkdtemp(made) != NULL);
    char *dir = realpath(made, NULL); /* on macOS, /tmp is a link of the system */
    char *home = st_asprintf("%s/home", dir), *real = st_asprintf("%s/real", dir);
    char *link = st_asprintf("%s/link", dir), *to_home = st_asprintf("%s/to-home", dir);
    char *below = st_asprintf("%s/link/new", dir), *text = st_asprintf("%s/real", made);
    CHECK(mkdir(home, 0700) == 0 && mkdir(real, 0700) == 0);
    CHECK(symlink("real", link) == 0 && symlink(home, to_home) == 0);

    char *got = resolved(text, home);
    CHECK_STR(got, real); /* the way there may go through links of the system */
    free(got);
    const struct {
        const char *path, *part;
    } refused[] = {{link, "goes through the link"},
                   {below, "goes through the link"},
                   {to_home, "goes through the link"},
                   {home, "too broad"},
                   {dir, "would expose"}};
    for (size_t i = 0; i < sizeof refused / sizeof *refused; i++) {
        got = resolved(refused[i].path, home);
        CHECK(strstr(got, refused[i].part) != NULL);
        free(got);
    }
    const char *const of_the_system[] = {"/bin", "/etc", "/bin/../bin/.", "/etc/../etc/.",
                                         "/nowhere/new"};
    for (size_t i = 0; i < sizeof of_the_system / sizeof *of_the_system; i++) {
        st_err err;
        char *want = st_resolve(of_the_system[i]);
        got = st_real_path(of_the_system[i], "path", &err);
        CHECK_STR(got, want);
        free(got);
        free(want);
    }
    CHECK(unlink(link) == 0 && unlink(to_home) == 0 && rmdir(real) == 0 && rmdir(home) == 0 &&
          rmdir(dir) == 0);
    free(dir);
    free(home);
    free(real);
    free(link);
    free(to_home);
    free(below);
    free(text);
}

void test_policy(void) {
    test_toml();
    test_rules();
    test_hash();
    test_links();
}
