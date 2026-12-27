/* SPDX-License-Identifier: Apache-2.0 */
#include "stanch/cli.h"
#include "stanch/gitstate.h"
#include "stanch/receipt.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* INVALID means the evidence is wrong. ERROR means it could not be examined. */
typedef enum { OK, INVALID, ERROR } verdict;

/* Checks that receipts cover every commit from `base` up to `target`.
 *
 * `target` starts as the commit where the newest run began. Going back through
 * the chain, each earlier receipt that ended in exactly the content of `target`
 * moves `target` to where that earlier run began. */
static verdict cover_gap(const char *repo, const st_receipt *newest, const char *base,
                         const st_archive *archive, size_t *used, st_err *err) {
    char target[65], prev[65] = "", hash[65];
    snprintf(target, sizeof target, "%s", newest->git_head_sha);
    if (newest->previous_receipt_hash)
        snprintf(prev, sizeof prev, "%s", newest->previous_receipt_hash);
    *used = 1;
    while (strcmp(target, base) != 0) {
        if (!prev[0]) {
            st_err_set(err, "commits between the base and %.12s are not covered by any receipt",
                       target);
            return INVALID;
        }
        st_receipt r;
        if (!st_archive_load(archive, prev, &r, err))
            return INVALID;
        ++*used;
        verdict v = OK;
        /* A run that began at the same commit adds nothing: the newer receipt
         * already covers everything since then. */
        if (!r.git_head_sha || !r.git_diff_sha256) {
            st_err_set(err, "an earlier receipt in the chain has no Git binding");
            v = INVALID;
        } else if (strcmp(r.git_head_sha, target) != 0) {
            int older = st_git_is_ancestor(repo, r.git_head_sha, target, err);
            if (older < 0 ||
                (older && !st_git_hash_commits(repo, r.git_head_sha, target, hash, err)))
                v = ERROR;
            else if (!older || strcmp(hash, r.git_diff_sha256) != 0) {
                st_err_set(err, "commits before %.12s do not match the earlier receipt", target);
                v = INVALID;
            } else
                snprintf(target, sizeof target, "%s", r.git_head_sha);
        }
        prev[0] = '\0';
        if (r.previous_receipt_hash)
            snprintf(prev, sizeof prev, "%s", r.previous_receipt_hash);
        st_receipt_free(&r);
        if (v != OK)
            return v;
    }
    return OK;
}

/* A file below .stanch, or the receipt file, in the commit that is checked. */
static bool accept_receipt(void *ctx, const char *path, const st_buf *content, st_err *why) {
    const st_strv *allowed = ctx;
    static const char archive[] = ST_ARCHIVE_DIR "/";
    char hash[65];
    st_receipt r;
    if (!st_receipt_verify(content->p, content->len, &r, why))
        return false;
    bool ok = st_key_allowed(allowed, r.key_id);
    if (!ok)
        st_err_set(why, "it was signed by a key that is not allowed");
    st_receipt_free(&r);
    /* An archived receipt is named after its own hash. */
    st_sha256_hex(content->p, content->len, hash);
    if (ok && strncmp(path, archive, sizeof archive - 1) == 0 &&
        strncmp(path + sizeof archive - 1, hash, 64) != 0) {
        st_err_set(why, "its name does not match its content");
        ok = false;
    }
    return ok;
}

static verdict check_repo(const st_cli *c, const st_receipt *r, const st_archive *archive,
                          char *summary, size_t summary_len, st_err *err) {
    if (!r->git_head_sha || !r->git_diff_sha256) {
        st_err_set(err, "the receipt has no Git binding, so it cannot be matched to code");
        return INVALID;
    }
    verdict v = ERROR;
    st_git_state git;
    char *head = NULL, *base = NULL, *start = NULL, *fork_point = NULL, hash[65];
    if (!st_git_inspect(c->repo, &git, err))
        return ERROR;
    if (!git.toplevel) {
        st_err_set(err, "%.200s is not a Git work tree", c->repo);
        return ERROR;
    }
    const char *repo = git.toplevel;
    bool clean = false, ambiguous = false;
    size_t used = 1;
    if (!st_git_is_complete(repo, err) ||
        !(head = st_git_resolve_commit(repo, c->head ? c->head : "HEAD", err)) ||
        (c->base && !(base = st_git_resolve_commit(repo, c->base, err))) ||
        !(start = st_git_resolve_commit(repo, r->git_head_sha, err)))
        goto out;
    int ancestor = st_git_is_ancestor(repo, start, head, err);
    if (ancestor < 0)
        goto out;
    if (!ancestor) {
        st_err_set(err, "the run started from commit %.12s, which is not part of this history",
                   start);
        v = INVALID;
        goto out;
    }
    if (!st_git_hash_commits(repo, start, head, hash, err))
        goto out;
    if (strcmp(hash, r->git_diff_sha256) != 0) {
        st_err_set(err, "the code does not match the receipt. Common causes: edits after the run, "
                        "files left uncommitted, or a merge or rebase");
        v = INVALID;
        goto out;
    }
    const char *from = start;
    if (base) {
        if (!(fork_point = st_git_merge_base(repo, base, head, &ambiguous, err))) {
            v = ambiguous ? INVALID : ERROR;
            goto out;
        }
        v = cover_gap(repo, r, fork_point, archive, &used, err);
        if (v != OK)
            goto out;
        v = ERROR;
        from = fork_point;
    }
    st_strv allowed = c->allowed_key_ids; /* a view of the list, not a copy */
    if (!st_git_check_excluded(repo, from, head, accept_receipt, &allowed, &clean, err))
        goto out;
    v = clean ? OK : INVALID;
    if (base)
        snprintf(summary, summary_len,
                 "matches %.12s, all changes since %.12s covered (%zu receipt%s)", head, fork_point,
                 used, used == 1 ? "" : "s");
    else
        snprintf(
            summary, summary_len,
            "matches %.12s, changes since %.12s covered; earlier commits not checked (use --base)",
            head, start);
out:
    free(fork_point);
    free(start);
    free(base);
    free(head);
    st_git_state_free(&git);
    return v;
}

/* Everything printed here comes from an untrusted file, so it is escaped. */
static void print_value(const char *label, const st_json *v) {
    printf("%-22s ", label);
    if (v->type == ST_NULL)
        printf("null");
    else if (v->type == ST_INT)
        printf("%" PRId64, v->integer);
    else if (v->type == ST_STR)
        st_print_escaped(v->str.p, v->str.len);
    else if (v->type == ST_ARR)
        for (size_t i = 0; i < v->n; i++) {
            printf(i ? " \"" : "\"");
            st_print_escaped(v->item[i]->str.p, v->item[i]->str.len);
            putchar('"');
        }
    putchar('\n');
}

static void print_receipt(const st_receipt *r) {
    static const char *const fields[] = {
        "key_id",       "timestamp_utc",   "command",           "exit_code",
        "network_mode", "refusal_count",   "refusal_count_min", "policy_hash",
        "git_head_sha", "git_diff_sha256", "tool_version",      "previous_receipt_hash"};
    printf("%-22s %s\n", "receipt_hash", r->hash);
    for (size_t i = 0; i < sizeof fields / sizeof *fields; i++)
        print_value(fields[i], st_json_get(r->doc, fields[i]));
    const st_json *platform = st_json_get(r->doc, "platform");
    static const char *const parts[] = {"os", "arch", "backend", "backend_version"};
    printf("%-22s", "platform");
    for (size_t i = 0; i < 4; i++) {
        const st_json *v = st_json_get(platform, parts[i]);
        putchar(' ');
        st_print_escaped(v->str.p, v->str.len);
    }
    putchar('\n');
}

static int invalid(const char *why) {
    printf("INVALID: ");
    st_print_escaped(why, strlen(why));
    putchar('\n');
    return ST_EXIT_INVALID;
}

int st_cmd_verify(const st_cli *c) {
    st_err err = {{0}};
    st_buf bytes = {0};
    st_receipt r = {0};
    char *dir = st_strdup(c->receipt), *near = NULL, *in_repo = NULL;
    char repo_summary[256] = "", chain_summary[96] = "";
    int code;

    st_read_result rr = st_read_file(c->receipt, ST_RECEIPT_MAX, &bytes, &err);
    if (rr != ST_READ_OK) {
        if (rr == ST_READ_TOO_LARGE) {
            code = invalid(err.msg);
        } else {
            fprintf(stderr, "stanch: %s\n", err.msg);
            code = ST_EXIT_UNREADABLE;
        }
        goto out;
    }
    if (!st_receipt_verify(bytes.p, bytes.len, &r, &err)) {
        code = invalid(err.msg);
        goto out;
    }
    if (!st_key_allowed(&c->allowed_key_ids, r.key_id)) {
        code = invalid("the signature is correct, but this key is not allowed");
        goto out;
    }

    char *slash = strrchr(dir, '/');
    if (slash)
        *slash = '\0';
    near = st_asprintf("%s/" ST_ARCHIVE_DIR, slash ? dir : ".");
    if (c->repo)
        in_repo = st_asprintf("%s/" ST_ARCHIVE_DIR, c->repo);
    const st_archive archive = {.dirs = {near, in_repo, NULL},
                                .allowed_key_ids = &c->allowed_key_ids};

    if (c->chain_root) {
        size_t n = 0;
        if (!st_chain_verify(&r, c->chain_root, &archive, &n, &err)) {
            code = invalid(err.msg);
            goto out;
        }
        snprintf(chain_summary, sizeof chain_summary, "verified back to the root (%zu receipt%s)",
                 n, n == 1 ? "" : "s");
    } else {
        snprintf(chain_summary, sizeof chain_summary, "%s",
                 r.previous_receipt_hash ? "present but not checked (use --chain-root)"
                                         : "none (first receipt)");
    }
    if (c->repo) {
        verdict v = check_repo(c, &r, &archive, repo_summary, sizeof repo_summary, &err);
        if (v == INVALID) {
            code = invalid(err.msg);
            goto out;
        }
        if (v == ERROR) {
            fprintf(stderr, "stanch: cannot check the repository: %s\n", err.msg);
            code = ST_EXIT_UNREADABLE;
            goto out;
        }
    }

    bool pinned = c->allowed_key_ids.n > 0;
    puts(pinned ? "VALID" : "VALID (signature only; signer is not pinned, use --allowed-key-id)");
    printf("%-22s %s\n", "signer", pinned ? "allowed key" : "NOT PINNED");
    printf("%-22s %s\n", "chain", chain_summary);
    printf("%-22s %s\n", "code", c->repo ? repo_summary : "not checked (use --repo)");
    /* The receipt of a failed command is as true as any other [R56]. But no one should
     * take "VALID" for "it worked". */
    const int64_t exit_code = st_json_get(r.doc, "exit_code")->integer;
    if (exit_code == 0)
        printf("%-22s %s\n", "outcome", "the command succeeded (exit code 0)");
    else
        printf("%-22s the command FAILED (exit code %" PRId64 ")\n", "outcome", exit_code);
    print_receipt(&r);
    code = ST_EXIT_OK;
out:
    /* A verdict that could not be delivered must not look like success. */
    if (fflush(stdout) != 0 && code == ST_EXIT_OK)
        code = ST_EXIT_UNREADABLE;
    free(in_repo);
    free(near);
    free(dir);
    st_receipt_free(&r);
    st_buf_free(&bytes);
    return code;
}
