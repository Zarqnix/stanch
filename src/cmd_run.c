/* SPDX-License-Identifier: Apache-2.0 */
#include "sandbox/sandbox.h"
#include "stanch/cli.h"
#include "stanch/gitstate.h"
#include "stanch/policy.h"
#include "stanch/receipt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* True if `path` is `dir` or lies beneath it. Both are resolved paths. */
static bool contains(const char *dir, const char *path) {
    size_t n = strlen(dir);
    if (strcmp(dir, "/") == 0)
        return true;
    return strncmp(path, dir, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

/* The Git top level, or the current directory outside a repository. */
static char *find_workspace(const st_git_state *git, const char *home, const char *key_dir,
                            st_err *err) {
    char *ws = realpath(git->toplevel ? git->toplevel : ".", NULL);
    if (!ws) {
        st_err_set(err, "cannot resolve the workspace directory");
        return NULL;
    }
    char *key = realpath(key_dir, NULL); /* NULL before the first key exists */
    if (contains(ws, home) || contains(ws, key ? key : key_dir)) {
        st_err_set(err, "the workspace %s is too broad: it contains your home directory or key",
                   ws);
        free(ws);
        ws = NULL;
    }
    free(key);
    return ws;
}

static bool load_policy(const st_cli *c, const char *home, st_policy *p, st_err *err) {
    if (c->policy && !st_policy_load(p, c->policy, home, err))
        return false;
    if (c->net && !st_policy_set_net(p, c->net, err))
        return false;
    if (c->net_allow.n > 0 && !st_policy_set_net_allow(p, &c->net_allow, err))
        return false;
    return st_policy_finish(p, err);
}

/* --chain links only to a receipt that is itself valid. */
static bool check_previous(const char *path, st_err *err) {
    st_buf b = {0};
    st_receipt r;
    st_err why;
    bool ok = st_read_file(path, ST_RECEIPT_MAX, &b, err) == ST_READ_OK;
    if (ok && !st_receipt_verify(b.p, b.len, &r, &why)) {
        st_err_set(err, "the --chain receipt is invalid: %.300s", why.msg);
        ok = false;
    } else if (ok) {
        st_receipt_free(&r);
    }
    st_buf_free(&b);
    return ok;
}

/* Milestone 1: everything up to the containment check. Without a sandbox
 * backend the check always fails, so no command is ever started. */
int st_cmd_run(const st_cli *c) {
    st_err err = {{0}};
    int code = ST_EXIT_USAGE;
    st_policy policy;
    st_policy_init(&policy, c->cmd == ST_CMD_RUN);
    st_git_state git = {0};
    char *key_dir = st_key_dir(&err), *ws = NULL;
    const char *home_env = getenv("HOME");
    char *home = home_env && home_env[0] == '/' ? realpath(home_env, NULL) : NULL;

    if (!key_dir || !home) {
        st_err_set(&err, "HOME must name an existing directory");
    } else if (load_policy(c, home, &policy, &err) &&
               (!c->chain || check_previous(c->chain, &err)) && st_git_inspect(".", &git, &err) &&
               (ws = find_workspace(&git, home, key_dir, &err)) != NULL) {
        if (!st_sandbox_probe(&err)) {
            fprintf(stderr, "stanch: refused: %s\nstanch: the command was not run\n", err.msg);
            code = ST_EXIT_REFUSED;
            err.msg[0] = '\0';
        }
    }
    if (err.msg[0])
        fprintf(stderr, "stanch: %s\n", err.msg);
    free(ws);
    free(home);
    free(key_dir);
    st_git_state_free(&git);
    st_policy_free(&policy);
    return code;
}
