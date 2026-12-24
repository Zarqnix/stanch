/* SPDX-License-Identifier: Apache-2.0 */
#include "sandbox/sandbox.h"
#include "stanch/cli.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>

static int version(void) {
    struct utsname u;
    char *backend = st_sandbox_describe();
    if (uname(&u) != 0)
        return ST_EXIT_INTERNAL;
    printf("stanch %s\nplatform: %s %s\nsandbox: %s\n", ST_VERSION, u.sysname, u.machine, backend);
    free(backend);
    return ST_EXIT_OK;
}

int main(int argc, char **argv) {
    /* Used by Stanch itself. See sandbox.h and cli.h. */
    if (argc > 1 && strcmp(argv[1], "__enter") == 0)
        return st_sandbox_enter(argc - 2, argv + 2);
    if (argc > 1 && strcmp(argv[1], "__marker") == 0)
        return st_sandbox_marker(argc - 2, argv + 2);
    if (argc > 1 && strcmp(argv[1], "__probe") == 0)
        return st_probe(argc - 2, argv + 2);
    st_cli c;
    st_err err;
    if (!st_cli_parse(argc, argv, &c, &err)) {
        fprintf(stderr, "stanch: %s\nTry: stanch --help\n", err.msg);
        return ST_EXIT_USAGE;
    }
    int code = ST_EXIT_OK;
    switch (c.cmd) {
    case ST_CMD_RUN:
    case ST_CMD_MCP:
        code = st_cmd_run(&c);
        break;
    case ST_CMD_VERIFY:
        code = st_cmd_verify(&c);
        break;
    case ST_CMD_SELFCHECK:
        code = st_cmd_selfcheck(argv[0]);
        break;
    case ST_CMD_VERSION:
        code = version();
        break;
    case ST_CMD_HELP:
        st_cli_usage();
        break;
    }
    st_cli_free(&c);
    return code;
}
