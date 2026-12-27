/* SPDX-License-Identifier: Apache-2.0 */
#include "leash.h"
#include "sandbox/sandbox.h"
#include "stanch/cli.h"
#include "stanch/gitstate.h"
#include "stanch/policy.h"
#include "stanch/receipt.h"
#include "stanch/tools.h"

#include <signal.h>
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
    /* A server reads. It may be given more to read, but nothing to write [R17]. */
    if (c->cmd == ST_CMD_MCP && p->write.n > 0) {
        st_err_set(err, "a policy for stanch mcp cannot make paths writable (filesystem.write)");
        return false;
    }
    return st_policy_finish(p, err) && st_policy_resolve(p, home, err);
}

/* True if a run could write to `path`: this one, or an earlier one in another repository.
 * No run has a workspace that contains the home directory. */
static bool is_in_reach(const char *path, const char *ws, const char *home, const st_policy *p) {
    bool found = strcmp(path, ws) != 0 && contains(ws, path);
    for (size_t i = 0; i < p->write.n; i++)
        found = found || (strcmp(path, p->write.v[i]) != 0 && contains(p->write.v[i], path));
    char *dir = st_strdup(path);
    for (char *end = strrchr(dir, '/'); !found && end && end != dir; end = strrchr(dir, '/')) {
        *end = '\0';
        if (contains(dir, home))
            break;
        found = st_tools_is_repository(dir);
    }
    free(dir);
    return found;
}

/* A command could loosen the policy for the next run, if it can write to the file [R58].
 * It cannot write to a stanch.toml, but it could move the folder of one away, and put
 * another with a looser one in its place. Only the top of a workspace cannot be moved. */
static bool policy_file_is_safe(const char *path, const char *ws, const char *home,
                                const st_policy *p, st_err *err) {
    char *real = realpath(path, NULL), *here = path[0] == '/' ? NULL : realpath(".", NULL);
    char *full = here ? st_asprintf("%s/%s", here, path) : st_strdup(path);
    char *link = st_foreign_link(full);
    char *place = st_strdup(real ? real : "");
    char *name = strrchr(place, '/');
    bool ok = false;
    if (name && strcmp(name, "/stanch.toml") == 0)
        *name = '\0';
    if (!real) {
        st_err_set(err, "cannot find the policy file %.300s", path);
    } else if (link) {
        st_err_set(err,
                   "the policy file %.200s is reached through the link %.200s, which a command "
                   "could point elsewhere. Name the real file instead: %.200s",
                   path, link, real);
    } else if (st_strv_has(&p->write, real) || is_in_reach(place, ws, home, p)) {
        st_err_set(err,
                   "a command could change or replace the policy file %.200s for the next run. "
                   "Name it stanch.toml and put it at the top of the repository, or keep it "
                   "outside any repository",
                   path);
    } else {
        ok = true;
    }
    free(place);
    free(link);
    free(full);
    free(here);
    free(real);
    return ok;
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

/* Reads the previous receipt and its hash before the run can replace it. */
static bool link_previous(const char *path, char hash[65], st_buf *bytes, st_err *err) {
    if (st_read_file(path, ST_RECEIPT_MAX, bytes, err) != ST_READ_OK)
        return false;
    st_sha256_hex(bytes->p, bytes->len, hash);
    return true;
}

/* Hashes the changes with Git confined, because the command could have altered
 * what Git reads. */
static bool hash_changes(const char *ws, const char *head, const st_git_guard *guard,
                         const char *key_dir, char out[65], st_err *err) {
    const char *base = getenv("TMPDIR");
    char *tmp = st_asprintf("%s/stanch-git-XXXXXX", base && base[0] == '/' ? base : "/tmp");
    st_strv prefix = {0};
    bool ok = mkdtemp(tmp) != NULL;
    if (!ok) {
        st_err_set(err, "cannot create a temporary directory");
    } else {
        ok = st_sandbox_for_git(guard->common_dir, tmp, key_dir, &prefix, err);
        if (ok) {
            st_git_confine(&prefix, tmp);
            ok = st_git_hash_worktree(ws, head, out, err);
            st_git_confine(NULL, NULL);
        }
        rmdir(tmp);
    }
    st_strv_free(&prefix);
    free(tmp);
    return ok;
}

typedef struct {
    const st_cli *cli;
    const st_policy *policy;
    const char *ws, *home, *key_dir;
    const st_git_state *git;
} run_context;

static void report_refusals(const st_sandbox_result *r, bool asked) {
    if (r->refusal_count >= 0)
        fprintf(stderr, "stanch: %lld operations were refused\n", (long long)r->refusal_count);
    else if (r->refusal_count_min >= 0)
        fprintf(stderr, "stanch: at least %lld operations were refused\n",
                (long long)r->refusal_count_min);
    else if (strcmp(ST_BACKEND, "landlock") != 0)
        fprintf(stderr, "stanch: refused operations could not be counted, because this account "
                        "cannot read the system log or the log did not respond\n");
    else if (asked)
        fprintf(stderr, "stanch: refused operations could not be counted\n");
}

/* Runs the command, then signs what happened. Returns the exit code. */
static int run_and_sign(const run_context *x) {
    st_err err = {{0}};
    st_git_guard guard = {0};
    st_buf prev = {0}, out = {0}, identity = {0};
    char prev_hash[65], diff[65], policy_hash[65];
    bool have_diff = false;
    int code = ST_EXIT_INTERNAL;
    char *version = NULL;
    st_signer *key = st_keystore_open(x->key_dir, &err);
    if (!key || (x->cli->chain && !link_previous(x->cli->chain, prev_hash, &prev, &err)) ||
        (x->git->toplevel && !st_git_guard_begin(x->ws, &guard, &err))) {
        fprintf(stderr, "stanch: %s\nstanch: the command was not run\n", err.msg);
        goto out;
    }
    /* Git's settings are protected by name. Under another name inside the workspace,
     * the command could change them. */
    if (guard.common_dir && contains(x->ws, guard.common_dir) &&
        strcmp(guard.common_dir + strlen(x->ws), "/.git") != 0) {
        fprintf(
            stderr,
            "stanch: refused: the Git directory %s cannot be protected, because it is inside the "
            "workspace and not called .git\nstanch: the command was not run\n",
            guard.common_dir);
        code = ST_EXIT_REFUSED;
        goto out;
    }
    st_git_identity(x->ws, &identity);
    st_policy_hash(x->policy, x->ws, x->home, policy_hash);

    const char *mode = st_net_mode_name(x->policy->net);
    fprintf(stderr, "stanch: workspace %s, network %s\n", x->ws, mode);
    const st_sandbox_spec spec = {.policy = x->policy,
                                  .workspace = x->ws,
                                  .git_dir = guard.common_dir,
                                  .home = x->home,
                                  .key_dir = x->key_dir,
                                  .command = x->cli->command,
                                  .git_config = identity.p,
                                  .count = x->cli->count_refusals};
    st_sandbox_result result;
    if (!st_sandbox_run(&spec, &result, &err)) {
        fprintf(stderr, "stanch: refused: %s\nstanch: the command was not run\n", err.msg);
        code = ST_EXIT_REFUSED;
        goto out;
    }
    report_refusals(&result, x->cli->count_refusals);
    if (result.planted) {
        fprintf(stderr,
                "stanch: the command ended with exit code %d, but no receipt was written: a run "
                "that creates such files must not pass a merge gate\n",
                result.exit_code);
        goto out;
    }

    /* A server cannot change the read-only workspace, and others may be changing it
     * while it ends. Its receipt therefore says nothing about the code. */
    if (x->git->head && x->cli->cmd != ST_CMD_MCP) {
        if (!st_git_guard_unchanged(&guard)) {
            fprintf(stderr, "stanch: warning: Git's settings changed during the run, so the "
                            "receipt does not cover the code\n");
        } else if (!hash_changes(x->ws, x->git->head, &guard, x->key_dir, diff, &err)) {
            goto no_receipt;
        } else {
            have_diff = true;
        }
    }
    version = st_sandbox_version();
    const st_receipt_input in = {.backend = ST_BACKEND,
                                 .backend_version = version,
                                 .command = x->cli->command,
                                 .exit_code = result.exit_code,
                                 .policy_hash = policy_hash,
                                 .network_mode = mode,
                                 .refusal_count = result.refusal_count,
                                 .refusal_count_min = result.refusal_count_min,
                                 .git_head_sha = x->git->head,
                                 .git_diff_sha256 = have_diff ? diff : NULL,
                                 .previous_receipt_hash = x->cli->chain ? prev_hash : NULL};
    if ((x->cli->chain && !st_receipt_archive(x->ws, &prev, &err)) ||
        !st_receipt_sign(&in, key, &out, &err))
        goto no_receipt;
    if (x->cli->cmd == ST_CMD_MCP) {
        /* Several servers can run in one workspace, so each gets its own file. */
        char *name = NULL;
        if (!st_receipt_store_mcp(x->ws, &out, &name, &err))
            goto no_receipt;
        fprintf(stderr, "stanch: receipt written to %s/%s\n", x->ws, name);
        free(name);
    } else if (!st_receipt_store(x->ws, &out, &err)) {
        goto no_receipt;
    } else {
        fprintf(stderr, "stanch: receipt written to %s/" ST_RECEIPT_FILE "\n", x->ws);
    }
    code = result.exit_code;
    goto out;

no_receipt:
    fprintf(stderr, "stanch: the command ended with exit code %d, but no receipt was written: %s\n",
            result.exit_code, err.msg);
out:
    free(version);
    st_buf_free(&prev);
    st_buf_free(&out);
    st_buf_free(&identity);
    st_git_guard_free(&guard);
    if (key)
        st_signer_free(key);
    return code;
}

/* After a client has killed `stanch mcp`, this long at most for the receipt [R41]. */
#define AFTERLIFE_S 5

int st_cmd_run(const st_cli *c) {
    st_err err = {{0}};
    int code = ST_EXIT_USAGE;
    /* Whoever reads the messages may stop reading. The receipt must be written anyway. */
    signal(SIGPIPE, SIG_IGN);
    if (c->cmd == ST_CMD_MCP && !st_leash_start(AFTERLIFE_S, &err)) {
        fprintf(stderr, "stanch: refused: %s\nstanch: the command was not run\n", err.msg);
        return ST_EXIT_REFUSED;
    }
    st_policy policy;
    st_policy_init(&policy, c->cmd == ST_CMD_RUN);
    st_git_state git = {0};
    char *key_dir = st_key_dir(&err), *ws = NULL;
    const char *home_env = getenv("HOME");
    char *home = home_env && home_env[0] == '/' ? realpath(home_env, NULL) : NULL;

    if (!key_dir || !home) {
        st_err_set(&err, "HOME must name an existing directory");
    } else if (load_policy(c, home, &policy, &err) &&
               (!c->chain || check_previous(c->chain, &err))) {
        const bool have_git = st_git_find(".", &policy.write, &err);
        if (have_git && (!st_git_inspect(".", &git, &err) ||
                         !(ws = find_workspace(&git, home, key_dir, &err)) ||
                         (c->policy && !policy_file_is_safe(c->policy, ws, home, &policy, &err))))
            goto out;
        if (have_git && st_sandbox_probe(&err)) {
            const run_context x = {.cli = c,
                                   .policy = &policy,
                                   .ws = ws,
                                   .home = home,
                                   .key_dir = key_dir,
                                   .git = &git};
            code = run_and_sign(&x);
        } else {
            fprintf(stderr, "stanch: refused: %s\nstanch: the command was not run\n", err.msg);
            code = ST_EXIT_REFUSED;
        }
        err.msg[0] = '\0';
    }
out:
    if (err.msg[0])
        fprintf(stderr, "stanch: %s\n", err.msg);
    free(ws);
    free(home);
    free(key_dir);
    st_git_state_free(&git);
    st_policy_free(&policy);
    return code;
}
