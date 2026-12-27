# Stanch receipt specification, version 1

This document is enough to write a verifier in any language. [`tests/interop/receipt.py`](../tests/interop/receipt.py) is a second implementation in about 40 lines of Python, and the project's tests check that it and Stanch agree.

## File format

A receipt is one JSON object in [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) (JCS) form, encoded as UTF-8. There is no byte order mark and no trailing newline.

- The only numbers are integers from −(2^53 − 1) to 2^53 − 1.
- Strings are valid Unicode and are not normalized. Unpaired surrogates are invalid.
- Object keys are unique.
- A file is at most 1 MiB, with at most 8 levels of nesting.

## Fields

Every field is required. An unknown field makes the receipt invalid.

| Field | Value |
|---|---|
| `schema_version` | `1` |
| `tool` | `"stanch"` |
| `tool_version` | Non-empty string |
| `key_id` | SHA-256 of the decoded `public_key`, 64 lowercase hex digits |
| `public_key` | Base64 of the signer's DER SubjectPublicKeyInfo |
| `timestamp_utc` | `YYYY-MM-DDTHH:MM:SSZ`, from the signer's own clock |
| `platform` | Object with exactly `os` (`linux`, `macos`), `arch` (`x86_64`, `arm64`), `backend` and `backend_version` (non-empty string). `backend` must be `landlock` on `linux` and `seatbelt` on `macos` |
| `command` | Array of strings with at least one element. The first is not empty |
| `exit_code` | Integer from 0 to 255 |
| `policy_hash` | 64 lowercase hex digits |
| `network_mode` | `none`, `allow` or `allowlist` |
| `refusal_count` | The number of refused operations that were counted (integer of at least 0), or null if they were not. Always null on `macos` |
| `refusal_count_min` | At least this many operations were refused (integer of at least 0), or null if nothing is known |
| `git_head_sha` | Commit where the run started (40 or 64 lowercase hex digits), or null |
| `git_diff_sha256` | 64 lowercase hex digits, or null. Always null if `git_head_sha` is null |
| `previous_receipt_hash` | SHA-256 of the previous receipt file, or null |
| `signature` | Base64 of the 64-byte signature |

If neither refusal field is null, `refusal_count` must be at least `refusal_count_min`. On `linux`, both must be null or both must hold the same number.

**What the minimum means.** macOS can drop log events without reporting it, so its receipts give only a minimum. A low minimum is not evidence that few operations were refused, and null is not zero.

**What null means on Linux.** Refusals were not counted. Counting slows the command down, so it happens only with `--count-refusals`. The number then covers every refused operation of these kinds: opening, creating, changing, deleting, renaming or running a file, blocked connections, and system calls that Stanch always blocks. Looking up a file's details is not counted, and there may be other operations that the kernel can refuse and that are not on the list.

No string may contain U+0000.

## Signature

- **Algorithm:** ECDSA on P-256 with SHA-256.
- **Signed bytes:** the JCS form of the receipt without its `signature` field.
- **Encoding:** `r || s`, each 32 bytes, big-endian. Not DER.
- **Low `s` only:** `s` must be at most half the group order. Verifiers **must** reject larger values, because `(r, n − s)` would otherwise be a second valid signature for the same receipt.
- **Public key:** 91 bytes of DER with an uncompressed point. The point must be on the curve.
- **Base64:** the standard alphabet with padding, no whitespace, and zero unused bits.

## Verifying

1. Reject files over 1 MiB, then parse strictly.
2. Check every field against the table. A receipt that names no sandbox (`none`), an unknown one, or one from the wrong operating system is invalid, and so is one whose two refusal fields contradict each other.
3. Serialize the parsed object with JCS and require it to equal the file, byte for byte.
4. Check `key_id` against `public_key`.
5. Verify the signature.
6. **Check that `key_id` belongs to a signer you trust.** Without this step, anyone can create a receipt that passes steps 1–5.

## Matching a receipt to code

`git_diff_sha256` is the SHA-256 of this command's output:

```text
git diff-tree -r -z --raw --no-renames --no-abbrev --no-relative \
    --ignore-submodules=none -O/dev/null <git_head_sha> <commit or tree> \
    -- . ':(exclude,top)stanch_receipt.json' ':(exclude,top).stanch'
```

**Do not rely on Git to leave the two paths out.** In a damaged commit, whose names are out of order, Git's search for them can end early and hide other files. Ask for the whole list, require each path to come after the one before it, and drop the records of `stanch_receipt.json` and of everything in `.stanch/`. For a well-formed commit the result is the same.

**Check what those two paths hold,** because the hash does not cover them. In the commit under review, every file that was added or changed there must be an ordinary, non-executable file with a valid receipt, signed by a key that you trust. A file in `.stanch/receipts/` must be named after its own SHA-256.

**Refuse a shallow clone, and more than one nearest common ancestor** (`git merge-base --all`) with the base. Otherwise a receipt can be reused to undo changes that others made to the base.

Run it from the top of the repository, with `GIT_NO_REPLACE_OBJECTS=1` so that replacement refs cannot change the answer. When signing, the second tree is the working tree as `git add -A` would record it. When verifying, it is the commit under review.

A verifier must also check that:

- `git_head_sha` is an ancestor of the commit.
- The excluded paths contain only receipts: regular, non-executable files named `stanch_receipt.json`, `.stanch/receipts/<sha256>.json` or `.stanch/mcp/<name>.json`.
- Commits between the review's merge base and `git_head_sha` are covered by earlier receipts in the chain. Going back through the chain, each earlier receipt must either start at the same commit as the later one, or have a `git_diff_sha256` that matches the changes from its own `git_head_sha` to the start of the later one.

## Chains

`previous_receipt_hash` names the previous receipt, which is stored as `.stanch/receipts/<sha256>.json`. To verify back to a known root, load each receipt by hash, check that the file has that hash, and verify it fully.

A chain shows that no link was changed or removed. It cannot show that later receipts were left out.
