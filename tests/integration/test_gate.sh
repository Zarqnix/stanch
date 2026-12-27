#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Attacks on the merge gate by someone who writes a pull request, but has no trusted key.
. "$(dirname "$0")/lib.sh"
R=stanch_receipt.json

# Reports every attack that works, not only the first.
FAILED=0
die() {
    echo "FAIL [test_gate:${BASH_LINENO[*]: -2:1}] $*" >&2
    [ ! -s "$T/out" ] || head -n 6 "$T/out" | sed 's/^/    /' >&2
    FAILED=$((FAILED + 1))
}
set +e
at() { export GIT_AUTHOR_DATE="2026-01-0$1T00:00:00Z" GIT_COMMITTER_DATE="2026-01-0$1T00:00:00Z"; }
gate() { "$STANCH" verify "$1/$R" --allowed-key-id "$KEY" --repo "$1" --base "$2" --head "$3"; }

# --- Someone else's receipt, reused to undo work on main [R53] ---
W=$T/bases
at 1
new_repo "$W"
echo vulnerable >"$W/security.txt"
echo last >"$W/zzz" # sorts after the names that Git searches for: see "a damaged tree"
commit "$W" base
at 2
echo fixed >"$W/security.txt"
commit "$W" "security fix"
fix=$(git -C "$W" rev-parse HEAD)
git -C "$W" checkout -q -b feature HEAD~1
at 3
echo f >"$W/feature.txt"
commit "$W" feature
start=$(git -C "$W" rev-parse HEAD)
at 4
echo more >>"$W/feature.txt"
receipt "$W" >/dev/null
KEY=$(key_id "$W/$R")
commit "$W" "honest work with a receipt"
honest=$(git -C "$W" rev-parse HEAD)
expect 0 "VALID" gate "$W" "$start" "$honest" # one common ancestor, so far
git -C "$W" checkout -q main
git -C "$W" merge -q --no-ff -m "merge feature" "$start"
main=$(git -C "$W" rev-parse HEAD)
evil=$(git -C "$W" commit-tree "$honest^{tree}" -p "$fix" -p "$start" -m "harmless title")
[ "$(git -C "$W" merge-base --all "$evil" "$main" | wc -l | tr -d ' ')" = 2 ] || die "the attack was not set up"
git -C "$W" checkout -q "$honest"
expect 1 "several common ancestors" gate "$W" "$main" "$evil"
# What the message advises must work.
git -C "$W" checkout -q -B advised "$honest"
git -C "$W" merge -q -m "bring up to date" main
git -C "$W" reset -q --soft main
receipt "$W" >/dev/null
commit "$W" "the same work, up to date"
expect 0 "VALID" gate "$W" "$main" HEAD
[ "$(cat "$W/security.txt")" = fixed ] || die "the advice undid work on main"
# The same if main has a receipt of its own, so that the two receipts conflict.
git -C "$W" checkout -q -b other main
echo other >"$W/other.txt"
receipt "$W" >/dev/null
commit "$W" "other work with a receipt"
git -C "$W" checkout -q advised
git -C "$W" merge -q other >"$T/out" 2>&1 && die "the receipts did not conflict"
[ "$(git -C "$W" diff --name-only --diff-filter=U)" = "$R" ] || die "more than the receipt conflicts"
git -C "$W" checkout -q --ours "$R"
commit "$W" "bring up to date"
git -C "$W" reset -q --soft other
receipt "$W" >/dev/null
commit "$W" "the same work, up to date again"
expect 0 "VALID" gate "$W" other HEAD

# --- The answer holds only for the base that was asked about ---
# This branch undoes the fix. It passes against a base without the fix, so a gate must
# compare with the newest commit of the base branch.
stale=$(git -C "$W" commit-tree "$honest^{tree}" -p "$main" -m "harmless title")
git -C "$W" checkout -q "$stale"
expect 0 "VALID" gate "$W" "$start" "$stale"
expect 1 "not covered by any receipt" gate "$W" "$main" "$stale"
unset GIT_AUTHOR_DATE GIT_COMMITTER_DATE

# --- Incomplete histories, in which Git can miss an ancestor ---
for depth in 1 2 3 5; do
    rm -rf "$T/shallow"
    git clone -q --no-single-branch --depth "$depth" --branch feature "file://$W" "$T/shallow"
    [ ! -e "$T/shallow/.git/shallow" ] || expect 2 "shallow clone" gate "$T/shallow" "origin/main" HEAD
done

# --- The receipt folder is not covered by the hash, so it may hold only receipts [R54] ---
base=$start
fresh() { # fresh: a clone of the honest branch, ready for one more commit
    rm -rf "$T/pr"
    git clone -q --branch feature "$W" "$T/pr"
    mkdir -p "$T/pr/.stanch/mcp"
}
cp "$W/$R" "$T/real.json"
new_repo "$T/stranger"
"$BUILD/mkreceipt" --key-dir "$T/key2" --workspace "$T/stranger" -- x >/dev/null
fresh
cp "$T/real.json" "$T/pr/.stanch/mcp/server.json"
commit "$T/pr" "a real receipt"
expect 0 "VALID" gate "$T/pr" "$base" HEAD
fresh
echo '{"scripts":{"install":"evil"}}' >"$T/pr/.stanch/mcp/package.json"
commit "$T/pr" "not a receipt"
expect 1 "must be a receipt" gate "$T/pr" "$base" HEAD
fresh
cp "$T/stranger/$R" "$T/pr/.stanch/mcp/server.json"
commit "$T/pr" "signed by a stranger"
expect 1 "key that is not allowed" gate "$T/pr" "$base" HEAD
expect 0 "NOT PINNED" "$STANCH" verify "$T/pr/$R" --repo "$T/pr" --base "$base"
fresh
cp "$T/real.json" "$T/pr/.stanch/receipts/$(printf '%064d' 0).json"
commit "$T/pr" "a wrong name"
expect 1 "name does not match" gate "$T/pr" "$base" HEAD
fresh
sed 's/agent/Agent/' "$T/real.json" >"$T/pr/.stanch/mcp/server.json"
commit "$T/pr" "an altered receipt"
expect 1 "must be a receipt" gate "$T/pr" "$base" HEAD

# --- A damaged tree: names out of order make Git's own search for paths end early ---
fresh
echo '#!/bin/sh' >"$T/pr/.stanch/run.sh"
chmod +x "$T/pr/.stanch/run.sh"
git -C "$T/pr" add -A
sorted=$(git -C "$T/pr" write-tree)
for last in .stanch "$R"; do
    tree=$(python3 - "$T/pr" "$sorted" "$last" <<'PY'
import subprocess, sys
repo, tree, last = sys.argv[1:]
git = lambda *a, **k: subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, **k).stdout
entries = []
for line in git("ls-tree", "-z", tree).split(b"\0")[:-1]:
    meta, name = line.split(b"\t", 1)
    mode, _, oid = meta.split()
    entries.append((name, mode.lstrip(b"0") + b" " + name + b"\0" + bytes.fromhex(oid.decode())))
entries.sort(key=lambda e: e[0] == last.encode())  # the chosen one goes last
print(git("hash-object", "-t", "tree", "-w", "--stdin", "--literally", input=b"".join(e[1] for e in entries)).decode().strip())
PY
    )
    damaged=$(git -C "$T/pr" commit-tree "$tree" -p HEAD -m damaged)
    ! gate "$T/pr" "$base" "$damaged" >"$T/out" 2>&1 || die "a hidden file passed the gate, with $last out of order"
    PASS=$((PASS + 1))
done

# --- What VALID means [R56] ---
new_repo "$T/failed"
echo x >>"$T/failed/a.txt"
receipt "$T/failed" --exit-code 7 >/dev/null
expect 0 "the command FAILED (exit code 7)" "$STANCH" verify "$T/failed/$R"
expect 0 "the command succeeded (exit code 0)" "$STANCH" verify "$W/$R"
[ "$FAILED" = 0 ] || { echo "test_gate: $FAILED failed, $PASS passed" >&2; exit 1; }
done_testing
