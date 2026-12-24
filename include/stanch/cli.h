/* SPDX-License-Identifier: Apache-2.0 */
#ifndef STANCH_CLI_H
#define STANCH_CLI_H

#include "stanch/util.h"

typedef enum {
    ST_CMD_RUN,
    ST_CMD_MCP,
    ST_CMD_VERIFY,
    ST_CMD_SELFCHECK,
    ST_CMD_VERSION,
    ST_CMD_HELP
} st_cmd;

typedef struct {
    st_cmd cmd;
    /* run, mcp */
    const char *net;
    st_strv net_allow;
    const char *chain;
    const char *policy;
    char **command; /* NULL-terminated, points into argv */
    /* verify */
    const char *receipt;
    st_strv allowed_key_ids;
    const char *chain_root;
    const char *repo;
    const char *base;
    const char *head;
} st_cli;

bool st_cli_parse(int argc, char **argv, st_cli *out, st_err *err);
void st_cli_free(st_cli *c);
void st_cli_usage(void);

int st_cmd_run(const st_cli *c);
int st_cmd_verify(const st_cli *c);
int st_cmd_selfcheck(const char *self);
/* Small actions that selfcheck performs inside the sandbox. */
int st_probe(int argc, char **argv);

#endif
