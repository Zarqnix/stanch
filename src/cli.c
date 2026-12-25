/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/cli.h"

#include <stdio.h>
#include <string.h>

void st_cli_usage(void) {
    puts("usage:\n"
         "  stanch run [--net=none|allow] [--net-allow <host,...>] [--chain <receipt.json>]\n"
         "             [--policy <stanch.toml>] [--count-refusals] -- <command> [args...]\n"
         "  stanch mcp [--net=none|allow] [--net-allow <host,...>] [--policy <stanch.toml>]\n"
         "             [--count-refusals] -- <command> [args...]\n"
         "  stanch verify <receipt.json> [--allowed-key-id <id>]... [--chain-root <hash>]\n"
         "                [--repo <dir> [--base <commit>] [--head <commit>]]\n"
         "  stanch selfcheck\n"
         "  stanch --version");
}

void st_cli_free(st_cli *c) {
    st_strv_free(&c->net_allow);
    st_strv_free(&c->allowed_key_ids);
}

enum { FOR_RUN = 1, FOR_MCP = 2, FOR_VERIFY = 4 };

static bool parse_options(int argc, char **argv, int kind, st_cli *c, st_err *err) {
    const struct {
        const char *name;
        int kinds;
        const char **one; /* may be given once */
        st_strv *many;    /* may be repeated */
    } options[] = {
        {"--net", FOR_RUN | FOR_MCP, &c->net, NULL},
        {"--net-allow", FOR_RUN | FOR_MCP, NULL, &c->net_allow},
        {"--chain", FOR_RUN, &c->chain, NULL},
        {"--policy", FOR_RUN | FOR_MCP, &c->policy, NULL},
        {"--allowed-key-id", FOR_VERIFY, NULL, &c->allowed_key_ids},
        {"--chain-root", FOR_VERIFY, &c->chain_root, NULL},
        {"--repo", FOR_VERIFY, &c->repo, NULL},
        {"--base", FOR_VERIFY, &c->base, NULL},
        {"--head", FOR_VERIFY, &c->head, NULL},
    };
    const size_t n_options = sizeof options / sizeof *options;
    int i = 0;
    for (; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (a[0] != '-' || !a[1]) {
            if (kind != FOR_VERIFY) {
                st_err_set(err, "put \"--\" before the command");
                return false;
            }
            if (c->receipt) {
                st_err_set(err, "only one receipt can be verified at a time");
                return false;
            }
            c->receipt = a;
            continue;
        }
        if (kind != FOR_VERIFY && strcmp(a, "--count-refusals") == 0) {
            c->count_refusals = true;
            continue;
        }
        size_t name_len = strcspn(a, "="), o = 0;
        while (o < n_options &&
               !((options[o].kinds & kind) && strlen(options[o].name) == name_len &&
                 strncmp(options[o].name, a, name_len) == 0))
            o++;
        if (o == n_options) {
            st_err_set(err, "unknown option %.100s", a);
            return false;
        }
        const char *value = a[name_len] ? a + name_len + 1 : (i + 1 < argc ? argv[++i] : NULL);
        if (!value || !value[0]) {
            st_err_set(err, "%s needs a value", options[o].name);
            return false;
        }
        if (options[o].many) {
            st_strv_add(options[o].many, value);
        } else if (*options[o].one) {
            st_err_set(err, "%s was given more than once", options[o].name);
            return false;
        } else {
            *options[o].one = value;
        }
    }
    if (kind == FOR_VERIFY) {
        if (i < argc && !c->receipt)
            c->receipt = argv[i++];
        if (i < argc) {
            st_err_set(err, "only one receipt can be verified at a time");
            return false;
        }
        return true;
    }
    c->command = argv + i;
    if (i >= argc || !argv[i][0]) {
        st_err_set(err, "no command was given after \"--\"");
        return false;
    }
    for (; i < argc; i++) {
        if (!st_utf8_valid(argv[i], strlen(argv[i]))) {
            st_err_set(err, "command arguments must be valid UTF-8 to be recorded in a receipt");
            return false;
        }
    }
    return true;
}

static bool check_net(const st_cli *c, st_err *err) {
    if (c->net && strcmp(c->net, "none") != 0 && strcmp(c->net, "allow") != 0) {
        st_err_set(err, "--net must be \"none\" or \"allow\"");
        return false;
    }
    if (c->net && c->net_allow.n > 0) {
        st_err_set(err, "use either --net or --net-allow, not both");
        return false;
    }
    return true;
}

static bool check_verify(const st_cli *c, st_err *err) {
    if (!c->receipt) {
        st_err_set(err, "no receipt was given");
        return false;
    }
    for (size_t i = 0; i < c->allowed_key_ids.n; i++) {
        if (!st_is_hex(c->allowed_key_ids.v[i], 64)) {
            st_err_set(err, "--allowed-key-id must be 64 lowercase hexadecimal digits");
            return false;
        }
    }
    if (c->chain_root && !st_is_hex(c->chain_root, 64)) {
        st_err_set(err, "--chain-root must be 64 lowercase hexadecimal digits");
        return false;
    }
    if (!c->repo && (c->base || c->head)) {
        st_err_set(err, "--base and --head need --repo");
        return false;
    }
    return true;
}

bool st_cli_parse(int argc, char **argv, st_cli *out, st_err *err) {
    *out = (st_cli){0};
    const char *cmd = argc > 1 ? argv[1] : NULL;
    bool ok = false;
    if (!cmd) {
        st_err_set(err, "no subcommand was given");
        return false;
    }
    if (strcmp(cmd, "--version") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 ||
        strcmp(cmd, "selfcheck") == 0) {
        out->cmd = strcmp(cmd, "--version") == 0   ? ST_CMD_VERSION
                   : strcmp(cmd, "selfcheck") == 0 ? ST_CMD_SELFCHECK
                                                   : ST_CMD_HELP;
        ok = argc == 2;
        if (!ok)
            st_err_set(err, "%s takes no arguments", cmd);
    } else if (strcmp(cmd, "run") == 0) {
        out->cmd = ST_CMD_RUN;
        ok = parse_options(argc - 2, argv + 2, FOR_RUN, out, err) && check_net(out, err);
    } else if (strcmp(cmd, "mcp") == 0) {
        out->cmd = ST_CMD_MCP;
        ok = parse_options(argc - 2, argv + 2, FOR_MCP, out, err) && check_net(out, err);
    } else if (strcmp(cmd, "verify") == 0) {
        out->cmd = ST_CMD_VERIFY;
        ok = parse_options(argc - 2, argv + 2, FOR_VERIFY, out, err) && check_verify(out, err);
    } else {
        st_err_set(err, "unknown subcommand \"%.100s\"", cmd);
    }
    if (!ok)
        st_cli_free(out);
    return ok;
}
