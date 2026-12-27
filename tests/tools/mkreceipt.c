/* SPDX-License-Identifier: Apache-2.0 */
/* Test tool: signs a receipt for the current state of a workspace without
 * running or sandboxing anything. It is never installed or released.
 *
 * Its receipts name the real backend, because `stanch verify` has no way to
 * accept anything else. Tests always sign them with throwaway keys. */
#include "stanch/gitstate.h"
#include "stanch/policy.h"
#include "stanch/receipt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int die(const char *msg) {
    fprintf(stderr, "mkreceipt: %s\n", msg);
    return 1;
}

int main(int argc, char **argv) {
    const char *key_dir = NULL, *workspace = NULL, *start = NULL, *chain = NULL;
    int exit_code = 0;
    int i = 1;
    for (; i + 1 < argc && strcmp(argv[i], "--") != 0; i += 2) {
        if (strcmp(argv[i], "--key-dir") == 0)
            key_dir = argv[i + 1];
        else if (strcmp(argv[i], "--workspace") == 0)
            workspace = argv[i + 1];
        else if (strcmp(argv[i], "--start") == 0)
            start = argv[i + 1];
        else if (strcmp(argv[i], "--chain") == 0)
            chain = argv[i + 1];
        else if (strcmp(argv[i], "--exit-code") == 0)
            exit_code = atoi(argv[i + 1]);
        else
            return die("unknown option");
    }
    if (!key_dir || !workspace || i + 1 >= argc)
        return die("usage: --key-dir D --workspace W [--start SHA] [--chain FILE] [--exit-code N] "
                   "-- CMD...");

    st_err err = {{0}};
    st_signer *key = st_keystore_open(key_dir, &err);
    if (!key)
        return die(err.msg);
    st_git_state git;
    if (!st_git_inspect(workspace, &git, &err))
        return die(err.msg);
    const char *head = start ? start : git.head;
    char diff[65], prev[65], policy_hash[65];
    if (head && !st_git_hash_worktree(workspace, head, diff, &err))
        return die(err.msg);
    st_buf old = {0}, out = {0};
    if (chain) {
        if (st_read_file(chain, ST_RECEIPT_MAX, &old, &err) != ST_READ_OK)
            return die(err.msg);
        st_sha256_hex(old.p, old.len, prev);
    }
    st_policy policy;
    st_policy_init(&policy, true);
    st_policy_hash(&policy, "/workspace", "/home", policy_hash);

    const st_receipt_input in = {.backend = ST_BACKEND,
                                 .backend_version = "test-tool",
                                 .command = argv + i + 1,
                                 .exit_code = exit_code,
                                 .policy_hash = policy_hash,
                                 .network_mode = "none",
                                 .refusal_count = -1,
                                 .refusal_count_min = strcmp(ST_BACKEND, "landlock") ? 7 : -1,
                                 .git_head_sha = head,
                                 .git_diff_sha256 = head ? diff : NULL,
                                 .previous_receipt_hash = chain ? prev : NULL};
    if (!st_receipt_sign(&in, key, &out, &err) || !st_receipt_store(workspace, &out, &err))
        return die(err.msg);
    char hash[65];
    st_sha256_hex(out.p, out.len, hash);
    puts(hash);
    st_buf_free(&old);
    st_buf_free(&out);
    st_policy_free(&policy);
    st_git_state_free(&git);
    st_signer_free(key);
    return 0;
}
