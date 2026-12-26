/* SPDX-License-Identifier: Apache-2.0 */
#include "src/sandbox/refusals.h"
#include "src/sandbox/seatbelt_profile.h"
#include "src/supervise.h"
#include "test.h"

#include <regex.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define KEXT "\\/System\\/Library\\/Extensions\\/Sandbox.kext\\/Contents\\/MacOS\\/Sandbox"

static char *event(const char *process, const char *sender, int when, const char *msg) {
    return st_asprintf(
        "{\"eventType\":\"logEvent\",\"machTimestamp\":%d,\"processImagePath\":\"%s\","
        "\"senderImagePath\":\"%s\",\"eventMessage\":\"%s\"}",
        when, process, sender, msg);
}

static int64_t counted(const char *process, const char *sender, int when, const char *msg) {
    const st_refusal_filter f = {.tag = "stanch-ab", .token = "canary-cd", .since = 100};
    st_refusal_tally t = {0};
    char *line = event(process, sender, when, msg);
    st_refusal_seen seen = {0};
    st_refusal_line(&t, &seen, &f, line, strlen(line));
    free(seen.slot);
    free(line);
    return t.count;
}

static void test_lines(void) {
#define ONE "Sandbox: burst(9) deny(1) file-read-data \\/x\\nstanch-ab"
    CHECK(counted("\\/kernel", KEXT, 100, ONE) == 1);
    CHECK(counted("\\/kernel", KEXT, 100, "1 duplicate report for " ONE) == 1);
    CHECK(counted("\\/kernel", KEXT, 100, "4999 duplicate reports for " ONE) == 4999);
    /* Everything that must not count. */
    CHECK(counted("\\/kernel", KEXT, 99, ONE) == 0); /* before the command */
    CHECK(counted("\\/kernel", KEXT, 100, "Sandbox: burst(9) deny(1) x\\nstanch-zz") == 0);
    CHECK(counted("\\/kernel", KEXT, 100, "Sandbox: x deny(1) \\/canary-cd\\nstanch-ab") == 0);
    CHECK(counted("\\/tmp\\/kernel", KEXT, 100, ONE) == 0);
    CHECK(counted("\\/kernel", "\\/tmp\\/fake", 100, ONE) == 0);
    CHECK(counted("\\/kernel", KEXT, 100, "9 lies about " ONE) == 0);
    CHECK(counted("\\/kernel", KEXT, 100, "99999999999999999999 duplicate reports for " ONE) == 0);
    CHECK(counted("\\/kernel", KEXT, 100, "note: " ONE) == 0);
}

/* `log show` on a busy Mac returns some events twice, next to each other or not. */
static void test_repeats(void) {
    const st_refusal_filter f = {.tag = "stanch-ab", .token = "canary-cd"};
    st_refusal_reader r = {0};
    st_refusal_tally t = {0};
    enum { events = 3000 };
    for (int round = 0; round < 3; round++)
        for (int i = 0; i < events; i++) {
            /* Two threads report at the same time, and every tenth line stands for four. */
            char *line = st_asprintf(
                "{\"machTimestamp\":%d,\"threadID\":%d,\"processImagePath\":"
                "\"/kernel\",\"senderImagePath\":\"%s\",\"eventMessage\":\"%s%s\"}\n",
                1000 + i / 2, 7 + i % 2, KEXT, i % 10 ? "" : "4 duplicate reports for ", ONE);
            st_refusal_feed(&r, &t, &f, line, strlen(line));
            if (i % 3 == 0)
                st_refusal_feed(&r, &t, &f, line, strlen(line));
            free(line);
        }
    CHECK(t.count == events + 3 * events / 10);
    st_refusal_reader_free(&r);
}

static void test_stream(void) {
    const st_refusal_filter f = {.tag = "stanch-ab", .token = "canary-cd"};
    st_buf all = {0};
    st_buf_str(&all,
               "Filtering the log data using \"stanch-ab\"\n[]\n{}\n{\"machTimestamp\":\"1\"}\n");
    for (int i = 0; i < 3; i++) {
        char *line = event("\\/kernel", KEXT, i, ONE);
        st_buf_str(&all, line);
        st_buf_ch(&all, '\n');
        free(line);
    }
    char *marker = event("\\/kernel", KEXT, 9, "Sandbox: m(1) deny(1) \\/canary-cd.1\\nstanch-ab");
    st_buf_str(&all, marker);
    st_buf_ch(&all, '\n');
    free(marker);
    for (size_t step = 1; step < 300; step += 7) { /* however the data is split up */
        st_refusal_reader r = {0};
        st_refusal_tally t = {0};
        for (size_t at = 0; at < all.len; at += step)
            st_refusal_feed(&r, &t, &f, all.p + at, all.len - at < step ? all.len - at : step);
        CHECK(t.count == 3 && st_refusal_markers(&t) == 1 && t.marker[1]);
        st_refusal_reader_free(&r);
    }
    /* A line that is too long is dropped, and the next one is read normally. */
    st_refusal_reader r = {0};
    st_refusal_tally t = {0};
    char *junk = st_malloc(100000);
    memset(junk, 'x', 100000);
    st_refusal_feed(&r, &t, &f, junk, 100000);
    st_refusal_feed(&r, &t, &f, "\n", 1);
    st_refusal_feed(&r, &t, &f, all.p, all.len);
    CHECK(t.count == 3);
    free(junk);
    st_refusal_reader_free(&r);
    st_buf_free(&all);
}

static void test_minimum(void) {
    const st_refusal_tally none = {.count = 7}, low = {.count = 5, .marker = {true}},
                           high = {.count = 9, .marker = {false, true}}, zero = {.marker = {true}};
    CHECK(st_refusal_minimum(&none, &none) == -1); /* unknown is not zero */
    CHECK(st_refusal_minimum(&none, &low) == 5);
    CHECK(st_refusal_minimum(&high, &low) == 9);
    CHECK(st_refusal_minimum(&low, &high) == 9);
    CHECK(st_refusal_minimum(&zero, &none) == 0);
}

/* True if one of the patterns in the rule that starts with `head` matches. */
static bool rule_matches(const char *rules, const char *head, const char *path) {
    const char *p = strstr(rules, head), *end = p ? strstr(p, ")\n(") : NULL;
    bool hit = false;
    while (p && (p = strstr(p, "(regex #\"")) != NULL && (!end || p < end)) {
        p += 9;
        char *pattern = st_strndup(p, strcspn(p, "\""));
        regex_t re;
        CHECK(regcomp(&re, pattern, REG_EXTENDED | REG_NOSUB) == 0);
        hit = hit || regexec(&re, path, 0, NULL, 0) == 0;
        regfree(&re);
        free(pattern);
    }
    return hit;
}

static void test_profile(void) {
    st_policy policy;
    st_policy_init(&policy, true);
    st_strv_add(&policy.env_templates, ".env.example");
    st_strv read = {0}, streams = {0}, params = {0};
    st_strv_add(&streams, "/elsewhere/log");
    st_strv_add(&read, "/data/\") (allow default) (\"");
    const st_profile_spec s = {.policy = &policy,
                               .read = &read,
                               .streams = &streams,
                               .tag = "stanch-ab",
                               .workspace = "/w/my \"project\")",
                               .home = "/home/u",
                               .key_dir = "/home/u/keys",
                               .private_tmp = "/t/tmp",
                               .self = "/opt/stanch"};
    st_buf rules = {0};
    st_profile_command(&s, &rules, &params);

    /* Paths must never become rules. */
    CHECK(strstr(rules.p, "allow default") == NULL);
    CHECK(strstr(rules.p, "project") == NULL);
    CHECK(strstr(rules.p, "/home/u") == NULL);
    CHECK(st_strv_has(&params, "WORKSPACE=/w/my \"project\")"));
    CHECK(st_strv_has(&params, "R0=/data/\") (allow default) (\""));
    CHECK(st_strv_has(&params, "KEYS=/home/u/keys"));
    CHECK(st_strv_has(&params, "H3=/home/u/.ssh"));
    CHECK(strncmp(rules.p, "(version 1)\n(deny default (with message \"stanch-ab\"))\n", 54) == 0);
    CHECK(strstr(rules.p, "(remote ip)") == NULL);
    /* A redirected file's size may be seen. Nothing else about it is allowed. */
    const char *log = NULL;
    for (size_t i = 0; i < params.n; i++)
        if (strstr(params.v[i], "=/elsewhere/log"))
            log = params.v[i];
    CHECK(log != NULL);
    char *use = st_asprintf("(allow file-read-metadata (literal (param \"%.*s\")))",
                            log ? (int)strcspn(log, "=") : 0, log ? log : "");
    CHECK(strstr(rules.p, use) != NULL);
    free(use);
    int depth = 0;
    for (const char *p = rules.p; *p; p++)
        depth += *p == '(' ? 1 : *p == ')' ? -1 : 0;
    CHECK(depth == 0);

    static const char write_rule[] = "(deny file-write* file-link\n";
    static const char *const kept[] = {"/w/.git",
                                       "/w/.GIT",
                                       "/w/.git/config",
                                       "/w/sub/.git/Config",
                                       "/w/.git/hooks",
                                       "/w/.git/hooks/a/b",
                                       "/w/.git/info/attributes",
                                       "/w/.git/modules/m/config",
                                       "/w/.claude",
                                       "/w/.vscode/x.json",
                                       "/w/.stanch/receipts/a",
                                       "/w/.claude/settings.json",
                                       "/w/stanch.toml",
                                       "/w/.mcp.json",
                                       "/w/stanch_receipt.json",
                                       "/w/.IDEA/workspace.xml",
                                       "/w/.git/con\xef\xac\x81g",
                                       "/w/.git/hoo\xe2\x84\xaas/x",
                                       ("/w/\xef\xac\x86"
                                        "anch.toml"),
                                       "/w/\xc5\xbftanch.toml",
                                       ("/w/.v\xc5\xbf"
                                        "code")};
    static const char *const free_[] = {"/w/.git/index",    "/w/.git/objects/ab/cd",
                                        "/w/.git/HEAD",     "/w/.gitignore",
                                        "/w/.github/x.yml", "/w/config",
                                        "/w/.claude/x",     "/w/hooks/a",
                                        "/w/xgit",          "/w/src/main.c",
                                        "/w/.git/config2",  "/w/caf\xc3\xa9"};
    for (size_t i = 0; i < sizeof kept / sizeof *kept; i++)
        CHECK(rule_matches(rules.p, write_rule, kept[i]));
    for (size_t i = 0; i < sizeof free_ / sizeof *free_; i++)
        CHECK(!rule_matches(rules.p, write_rule, free_[i]));
    static const char env_rule[] = "(deny file-read-data";
    CHECK(rule_matches(rules.p, env_rule, "/w/.env"));
    CHECK(rule_matches(rules.p, env_rule, "/w/a/.ENV.local"));
    CHECK(rule_matches(rules.p, env_rule, "/w/.env/file"));
    CHECK(!rule_matches(rules.p, env_rule, "/w/.envrc"));
    CHECK(!rule_matches(rules.p, env_rule, "/w/x.env"));
    /* Later rules win, so the exception must follow the rule. */
    const char *env = strstr(rules.p, env_rule), *template = strstr(rules.p, "/[.]env[.]example$");
    CHECK(env && template && env < template);
    st_strv_free(&params);

    size_t default_len = rules.len;
    st_buf_free(&rules);
    policy.net = ST_NET_ALLOW;
    st_profile_command(&s, &rules, &params);
    CHECK(strstr(rules.p, "(allow network-outbound (remote ip)") != NULL);
    CHECK(rules.len > default_len);
    st_strv_free(&params);
    st_buf_free(&rules);
    /* With an allowlist, one local port and nothing else. */
    policy.net = ST_NET_ALLOWLIST;
    st_profile_spec with_proxy = s;
    with_proxy.proxy_port = 49152;
    st_profile_command(&with_proxy, &rules, &params);
    CHECK(strstr(rules.p, "(allow network-outbound (remote tcp \"localhost:49152\"))") != NULL);
    CHECK(strstr(rules.p, "(remote ip)") == NULL && strstr(rules.p, "mDNSResponder") == NULL);
    st_strv_free(&params);
    st_buf_free(&rules);
    st_profile_proxy("/home/u", "/home/u/keys", &rules, &params);
    CHECK(strstr(rules.p, "(deny file-write*)") != NULL && strstr(rules.p, "/home/u") == NULL);
    CHECK(st_strv_has(&params, "KEYS=/home/u/keys") && st_strv_has(&params, "H3=/home/u/.ssh"));
    st_strv_free(&params);
    st_buf_free(&rules);
    policy.workspace_writable = false;
    st_profile_command(&s, &rules, &params);
    CHECK(strstr(rules.p, "file-write* file-link file-map-executable process-exec (subpath (param "
                          "\"WORKSPACE\"") == NULL);
    st_strv_free(&params);
    st_buf_free(&rules);
    st_strv_free(&read);
    st_strv_free(&streams);
    st_policy_free(&policy);
}

static void no_input(void *ctx, int index) {
    (void)ctx, (void)index;
}

static int supervised(int (*child)(void), int signal_after_ms, int sig) {
    st_err err;
    st_supervisor *s = st_supervise_begin(&err);
    pid_t pid = fork();
    if (pid == 0) {
        st_supervise_child();
        _exit(child());
    }
    st_supervise_adopt(s, pid);
    int64_t at = st_now_ms() + signal_after_ms, limit = st_now_ms() + 20000;
    bool sent = signal_after_ms < 0, done = false;
    while (!(done = st_supervise_step(s, NULL, 0, no_input, NULL, 20)) && st_now_ms() < limit)
        if (!sent && st_now_ms() >= at) {
            kill(getpid(), sig);
            sent = true;
        }
    CHECK(done);
    int code = st_supervise_status(s);
    st_supervise_end(s);
    return code;
}

static int child_exits(void) {
    return 42;
}
static int child_waits(void) {
    pause();
    return 0;
}
static int child_kills_itself(void) {
    raise(SIGKILL);
    return 0;
}

static void test_supervise(void) {
    CHECK(supervised(child_exits, -1, 0) == 42);
    CHECK(supervised(child_kills_itself, -1, 0) == 128 + SIGKILL);
    /* Signals sent to Stanch reach the child, and Stanch survives them. */
    CHECK(supervised(child_waits, 100, SIGINT) == 128 + SIGINT);
    CHECK(supervised(child_waits, 100, SIGTERM) == 128 + SIGTERM);
    CHECK(supervised(child_waits, 100, SIGHUP) == 128 + SIGHUP);
}

void test_sandbox(void) {
    test_lines();
    test_stream();
    test_repeats();
    test_minimum();
    test_profile();
    test_supervise();
}
