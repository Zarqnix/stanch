# SPDX-License-Identifier: Apache-2.0
# shellcheck shell=bash
# Shared helpers. Each test file runs in its own temporary directory and HOME.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
BUILD=${BUILD:-$ROOT/build}
# On Ubuntu 24.04 only an installed Stanch can create a sandbox.
STANCH=${STANCH:-$BUILD/stanch}
T=$(mktemp -d "${TMPDIR:-/tmp}/stanch-it.XXXXXX")
T=$(cd "$T" && pwd -P)
trap 'chmod -R u+rwX "$T"; rm -rf "$T"' EXIT
export HOME=$T/home GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0
# A private TMPDIR lets tests see exactly what Stanch leaves behind.
export TMPDIR=$T/tmp
mkdir "$HOME" "$TMPDIR"
git config --global user.name Test
git config --global user.email test@example.invalid
git config --global init.defaultBranch main
git config --global protocol.file.allow always
git config --global commit.gpgsign false
PASS=0

die() {
    echo "FAIL [$(basename "$0")] $*" >&2
    [ ! -s "$T/out" ] || sed 's/^/    /' "$T/out" >&2
    exit 1
}
# expect <exit code> <text that must appear> <command...>
expect() {
    local want=$1 text=$2 code=0
    shift 2
    "$@" >"$T/out" 2>&1 || code=$?
    [ "$code" = "$want" ] || die "exit $code, wanted $want: $*"
    grep -qF -- "$text" "$T/out" || die "output lacks \"$text\": $*"
    PASS=$((PASS + 1))
}
# True if this copy of Stanch can create a sandbox here. With NEED_SANDBOX, a
# refusal is an error, so that CI cannot skip these tests without anyone noticing.
has_sandbox() {
    mkdir "$T/probe"
    (cd "$T/probe" && "$STANCH" run -- true) >"$T/out" 2>&1 && return 0
    [ -z "${NEED_SANDBOX:-}" ] || die "no sandbox, although one is needed here"
    return 1
}
receipt() { # receipt <workspace> [mkreceipt options]
    local ws=$1
    shift
    "$BUILD/mkreceipt" --key-dir "$T/key" --workspace "$ws" "$@" -- agent --do-work
}
sha256() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }
key_id() { "$STANCH" verify "$1" | awk '$1 == "key_id" { print $2 }'; }
commit() { # commit <repo> <message>
    git -C "$1" add -A
    git -C "$1" commit -qm "$2"
}
new_repo() { # new_repo <path> [git init options]
    local path=$1
    shift
    git init -q "$@" "$path"
    echo one >"$path/a.txt"
    echo two >"$path/b.txt"
    # Without the path, two repositories made in the same second would have the
    # same commit ID.
    commit "$path" "base of $path"
}
done_testing() { echo "ok   $(basename "$0" .sh): $PASS checks"; }
