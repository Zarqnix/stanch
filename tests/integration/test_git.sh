#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
. "$(dirname "$0")/lib.sh"
R=stanch_receipt.json

# --- An ordinary run, checked in a separate clone with awkward settings ---
new_repo "$T/w"
W=$T/w
echo ignored >"$W/.gitignore"
commit "$W" ignore
BASE=$(git -C "$W" rev-parse HEAD)
work() {
    echo more >>"$1/a.txt"
    rm "$1/b.txt"
    mkdir -p "$1/d"
    echo x >"$1/d/new \"file\""
    echo r >"$1/zz.sh"
    chmod +x "$1/zz.sh"
    ln -sf /etc/passwd "$1/link"
    echo z >"$1/ignored"
}
work "$W"
objects() { find "$1/.git/objects" -type f | sort | git hash-object --stdin; }
before=$(objects "$W")$(git hash-object "$W/.git/index")
receipt "$W" >/dev/null
[ "$before" = "$(objects "$W")$(git hash-object "$W/.git/index")" ] || die "hashing changed the repository"
[ -z "$(ls -A "$TMPDIR")" ] || die "temporary files were left behind"
expect 1 "does not match the receipt" "$STANCH" verify "$W/$R" --repo "$W"
commit "$W" agent
KEY=$(key_id "$W/$R")
git clone -q "$W" "$T/ci"
printf 'zz.sh\na.txt\n' >"$T/order"
git -C "$T/ci" config diff.orderFile "$T/order"
git -C "$T/ci" config diff.noprefix true
git -C "$T/ci" config diff.renames copies
git -C "$T/ci" config diff.relative true
git -C "$T/ci" config core.abbrev 5
expect 0 "all changes since" "$STANCH" verify "$T/ci/$R" --repo "$T/ci" --base "$BASE" --allowed-key-id "$KEY"
expect 0 "matches" "$STANCH" verify "$T/ci/$R" --repo "$T/ci/d"
expect 0 "use --base" "$STANCH" verify "$T/ci/$R" --repo "$T/ci"
expect 0 "NOT PINNED" "$STANCH" verify "$T/ci/$R"
expect 1 "key is not allowed" "$STANCH" verify "$T/ci/$R" --allowed-key-id "${KEY//[0-9]/0}"
expect 2 "was not found" "$STANCH" verify "$T/ci/$R" --repo "$T/ci" --base nope
expect 2 "was not found" "$STANCH" verify "$T/ci/$R" --repo "$T/ci" --head --all
expect 2 "not a Git work tree" "$STANCH" verify "$T/ci/$R" --repo "$HOME"
git clone -q --depth 1 "file://$W" "$T/shallow"
expect 2 "shallow clone" "$STANCH" verify "$T/shallow/$R" --repo "$T/shallow"

# --- Attacks on the gate ---
git clone -q "$T/ci" "$T/evil"
E=$T/evil
echo backdoor >>"$E/a.txt"
commit "$E" evil
expect 1 "does not match the receipt" "$STANCH" verify "$E/$R" --repo "$E" --base "$BASE"
# A replacement ref must not make the tampered commit look like the good one.
git -C "$E" replace HEAD "$(git -C "$E" rev-parse HEAD~1)"
expect 1 "does not match the receipt" "$STANCH" verify "$E/$R" --repo "$E" --base "$BASE"

hide() { # hide <path>: add a file where the hash does not look
    rm -rf "$T/hide"
    git clone -q "$T/ci" "$T/hide"
    mkdir -p "$(dirname "$T/hide/$1")"
    echo payload >"$T/hide/$1"
}
for p in .stanch/run.sh .stanch/receipts/x.json .stanch/receipts/sub/a.json .stanch/mcp/a/b.json; do
    hide "$p"
    commit "$T/hide" hidden
    expect 1 "is not a receipt" "$STANCH" verify "$T/hide/$R" --repo "$T/hide"
done
hide .stanch/mcp/ok.json
cp "$T/ci/$R" "$T/hide/.stanch/mcp/ok.json"
commit "$T/hide" "plain receipt file"
expect 0 "VALID" "$STANCH" verify "$T/hide/$R" --repo "$T/hide"
chmod +x "$T/hide/.stanch/mcp/ok.json"
commit "$T/hide" "executable receipt"
expect 1 "is not a receipt" "$STANCH" verify "$T/hide/$R" --repo "$T/hide"
hide STANCH_RECEIPT.JSON2
commit "$T/hide" "similar name"
expect 1 "does not match" "$STANCH" verify "$T/hide/$R" --repo "$T/hide"

# A receipt from an unrelated history.
new_repo "$T/other"
receipt "$T/other" >/dev/null
expect 2 "was not found" "$STANCH" verify "$T/other/$R" --repo "$T/ci"
git -C "$T/ci" fetch -q "$T/other" main:other
expect 1 "not part of this history" "$STANCH" verify "$T/other/$R" --repo "$T/ci"

# --- Git features that run programs must stay off while hashing ---
new_repo "$T/hook"
printf '#!/bin/sh\ntouch "%s"\n' "$T/pwned" >"$T/hook/.git/hooks/post-index-change"
chmod +x "$T/hook/.git/hooks/post-index-change"
git -C "$T/hook" config core.fsmonitor "touch $T/pwned; false"
echo x >>"$T/hook/a.txt"
receipt "$T/hook" >/dev/null
[ ! -e "$T/pwned" ] || die "a hook or fsmonitor program was run"
PASS=$((PASS + 1))

# --- Content conversion, submodules, worktrees, SHA-256, odd paths ---
round_trip() { # round_trip <workspace>: receipt, commit, verify
    receipt "$1" >/dev/null
    commit "$1" agent
    expect 0 "VALID" "$STANCH" verify "$1/$R" --repo "$1" --base HEAD~1
}
new_repo "$T/filter"
git -C "$T/filter" config filter.up.clean 'tr a-z A-Z'
echo '*.up filter=up' >"$T/filter/.gitattributes"
echo shout >"$T/filter/x.up"
round_trip "$T/filter"
[ "$(git -C "$T/filter" show HEAD:x.up)" = SHOUT ] || die "the filter was not used"

new_repo "$T/crlf"
git -C "$T/crlf" config core.autocrlf true
printf 'l1\r\nl2\r\n' >"$T/crlf/win.txt"
round_trip "$T/crlf"

new_repo "$T/super"
git -C "$T/super" submodule --quiet add "$T/other" sub
commit "$T/super" "add submodule"
git -C "$T/super/sub" commit -q --allow-empty -m moved
git -C "$T/super" config diff.ignoreSubmodules all
round_trip "$T/super"

git -C "$W" worktree add -q "$T/linked" -b linked
echo l >"$T/linked/l.txt"
round_trip "$T/linked"

new_repo "$T/sha256" --object-format=sha256
echo s >"$T/sha256/s"
round_trip "$T/sha256"

ODD="$T/odd:\"dir\" \\x"
new_repo "$ODD"
echo o >"$ODD/o"
round_trip "$ODD"

new_repo "$T/sparse"
git -C "$T/sparse" config core.sparseCheckout true
expect 1 "sparse checkouts are not supported" receipt "$T/sparse"

# --- No commits, and no repository ---
git init -q "$T/empty"
receipt "$T/empty" >/dev/null
expect 1 "no Git binding" "$STANCH" verify "$T/empty/$R" --repo "$T/empty"
mkdir "$T/plain"
receipt "$T/plain" >/dev/null
expect 0 "VALID" "$STANCH" verify "$T/plain/$R"
# Receipts written by other runs at the same moment do not disturb the hashing.
mkdir -p "$W/.stanch/mcp"
(
    while [ ! -e "$T/stop" ]; do
        for i in 1 2 3 4 5 6 7 8; do
            echo x >"$W/.stanch/mcp/.tmp-$i" && mv "$W/.stanch/mcp/.tmp-$i" "$W/.stanch/mcp/r$i.json"
        done
        rm -f "$W"/.stanch/mcp/r*.json
    done
) &
churn=$!
for _ in $(seq 40); do receipt "$W" >/dev/null 2>"$T/out" || die "hashing failed beside another run's receipts"; done
touch "$T/stop"
wait "$churn"
PASS=$((PASS + 1))
done_testing
