#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Tests the action's scripts with a Stanch built from this repository.
#   run.sh <stanch> <mkreceipt>
set -euo pipefail
stanch=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
mkreceipt=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
action=$(cd "$(dirname "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "${T:?}"' EXIT
export HOME=$T/home GIT_CONFIG_NOSYSTEM=1 RUNNER_TEMP=$T/tmp GITHUB_ENV=$T/env GITHUB_STEP_SUMMARY=$T/summary
mkdir "$HOME" "$RUNNER_TEMP"
git config --global user.name Test
git config --global user.email test@example.invalid
git config --global init.defaultBranch main
pass=0
check() { # check <wanted exit code> <text that must appear in output or summary> <command...>
    local want=$1 text=$2 code=0
    shift 2
    : >"$GITHUB_STEP_SUMMARY"
    "$@" >"$T/out" 2>&1 || code=$?
    [ "$code" = "$want" ] || { echo "FAIL: exit $code, wanted $want: $*" >&2; cat "$T/out" >&2; exit 1; }
    [ -z "$text" ] || grep -qF -- "$text" "$T/out" "$GITHUB_STEP_SUMMARY" || { echo "FAIL: \"$text\" is missing: $*" >&2; cat "$T/out" "$GITHUB_STEP_SUMMARY" >&2; exit 1; }
    pass=$((pass + 1))
}

# --- install.sh: nothing runs unless the pinned SHA-256 matches ---
mkdir -p "$T/copy" "$T/site"
cp "$action"/*.sh "$action/release.txt" "$T/copy/"
check 1 "pins no Stanch release" "$T/copy/install.sh"
case "$(uname -s)-$(uname -m)" in
Linux-x86_64) platform=linux-x86_64 ;; Linux-aarch64) platform=linux-arm64 ;;
Darwin-arm64) platform=macos-arm64 ;; *) platform=macos-x86_64 ;;
esac
asset=stanch-9.9.9-$platform.tar.gz
mkdir "$T/stanch-9.9.9-$platform"
cp "$stanch" "$T/stanch-9.9.9-$platform/stanch"
tar -czf "$T/site/$asset" -C "$T" "stanch-9.9.9-$platform"
sum=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$T/site/$asset")
export STANCH_RELEASE_URL=file://$T/site
printf 'version 9.9.9\n%s  %s\n' "$(printf '0%.0s' {1..64})" "$asset" >"$T/copy/release.txt"
check 1 "Nothing was run" "$T/copy/install.sh"
if [ -s "$GITHUB_ENV" ] || [ -n "$(find "$RUNNER_TEMP" -name stanch -type f)" ]; then
    echo "FAIL: a file with the wrong hash was unpacked" >&2
    exit 1
fi
printf 'version 9.9.9\n' >"$T/copy/release.txt"
check 1 "no SHA-256 is pinned" "$T/copy/install.sh"
printf 'version 9.9.9\n%s  %s\n' "$sum" "$asset" >"$T/copy/release.txt"
check 0 "" "$T/copy/install.sh"
# shellcheck disable=SC1090
. "$GITHUB_ENV"
export STANCH_BIN
"$STANCH_BIN" --version >/dev/null

# --- verify.sh ---
repo=$T/repo
git init -q "$repo"
cd "$repo"
echo one >a.txt
git add -A && git commit -qm base
base=$(git rev-parse HEAD)
echo two >>a.txt
# shellcheck disable=SC2016 # the text must reach the receipt as it is
"$mkreceipt" --key-dir "$T/key" --workspace "$repo" -- agent '<script>alert(1)</script>' '$(touch pwned)' '| a | b |' >/dev/null
git add -A && git commit -qm "agent work"
key=$("$stanch" verify stanch_receipt.json | awk '$1 == "key_id" { print $2 }')
other=$(printf 'a%.0s' {1..64})
gate() { INPUT_ALLOWED_KEY_IDS=$1 INPUT_BASE=$base INPUT_HEAD=$(git rev-parse HEAD) INPUT_RECEIPT=${2:-stanch_receipt.json} "$action/verify.sh"; }
check 0 "Stanch receipt: accepted" gate "$key"
check 0 "Stanch receipt: accepted" gate "$other,
$key"
# What the receipt says reaches the summary as text only.
grep -qF '&lt;script&gt;' "$GITHUB_STEP_SUMMARY" || { echo "FAIL: markup was not escaped" >&2; exit 1; }
! grep -qF '<script>' "$GITHUB_STEP_SUMMARY" || { echo "FAIL: markup reached the summary" >&2; exit 1; }
[ ! -e pwned ] || { echo "FAIL: text from the receipt ran as a command" >&2; exit 1; }
check 1 "allowed-key-ids is empty" gate ""
check 1 "64 lowercase hexadecimal" gate "not-a-key"
check 1 "not accepted" gate "$other"
check 1 "has no receipt" gate "$key" missing.json
sed 's/"exit_code":0/"exit_code":1/' stanch_receipt.json >tampered.json
check 1 "not accepted" gate "$key" tampered.json
echo extra >>a.txt && git commit -qam "a change after the run"
check 1 "not accepted" gate "$key"
echo "ok   stanch-action: $pass checks"
