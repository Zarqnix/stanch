/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/cli.h"
#include "test.h"

#define H64 "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static bool parse(st_cli *c, const char *const *args) {
    char *argv[16] = {(char *)"stanch"};
    int n = 1;
    for (; *args; args++)
        argv[n++] = (char *)(uintptr_t)*args;
    st_err err;
    return st_cli_parse(n, argv, c, &err);
}

#define PARSE(...) parse(&c, (const char *const[]){__VA_ARGS__, NULL})

void test_cli(void) {
    st_cli c;
    CHECK(PARSE("run", "--net=none", "--policy", "p", "--chain=c", "--", "ls", "-l"));
    CHECK_STR(c.net, "none");
    CHECK_STR(c.policy, "p");
    CHECK_STR(c.chain, "c");
    st_cli_free(&c);
    CHECK(PARSE("run", "--net-allow", "a,b", "--net-allow=c", "--", "x") && c.net_allow.n == 2);
    st_cli_free(&c);
    CHECK(PARSE("mcp", "--", "x") && c.cmd == ST_CMD_MCP && !c.count_refusals);
    CHECK(PARSE("run", "--count-refusals", "--net=allow", "--", "x") && c.count_refusals);
    CHECK(PARSE("run", "--", "x", "--count-refusals") && !c.count_refusals); /* the command's */
    CHECK(!PARSE("run", "--count-refusals=1", "--", "x"));
    CHECK(!PARSE("verify", "r", "--count-refusals"));
    CHECK(PARSE("verify", "r", "--allowed-key-id", H64, "--chain-root=" H64) &&
          c.allowed_key_ids.n == 1);
    st_cli_free(&c);
    CHECK(PARSE("verify", "--", "-odd-name"));
    CHECK_STR(c.receipt, "-odd-name");
    CHECK(PARSE("--version") && c.cmd == ST_CMD_VERSION);
    CHECK(PARSE("selfcheck") && c.cmd == ST_CMD_SELFCHECK);

    CHECK(!parse(&c, (const char *const[]){NULL}));
    CHECK(!PARSE("bogus"));
    CHECK(!PARSE("--version", "x"));
    CHECK(!PARSE("run"));
    CHECK(!PARSE("run", "--"));
    CHECK(!PARSE("run", "--", ""));
    CHECK(!PARSE("run", "ls")); /* "--" is required */
    CHECK(!PARSE("run", "--net", "--", "ls"));
    CHECK(!PARSE("run", "--net=allowlist", "--", "ls"));
    CHECK(!PARSE("run", "--net=none", "--net=allow", "--", "ls"));
    CHECK(!PARSE("run", "--net=allow", "--net-allow=a", "--", "ls"));
    CHECK(!PARSE("run", "--allowed-key-id", H64, "--", "ls"));
    CHECK(!PARSE("run", "--", "ls", "\xff"));
    CHECK(PARSE("mcp", "--policy", "p", "--", "x") && c.policy && c.cmd == ST_CMD_MCP);
    CHECK(!PARSE("mcp", "--chain", "p", "--", "x"));
    CHECK(!PARSE("verify"));
    CHECK(!PARSE("verify", "a", "b"));
    CHECK(!PARSE("verify", "a", "--allowed-key-id", "ABC"));
    CHECK(!PARSE("verify", "a", "--allowed-key-id="));
    CHECK(!PARSE("verify", "a", "--chain-root", "x"));
    CHECK(!PARSE("verify", "a", "--base", "x"));
    CHECK(!PARSE("verify", "a", "--ne", "x"));
}
