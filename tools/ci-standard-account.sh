#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs selfcheck as a macOS user without administrator rights. Such a user cannot
# read the system log: the sandbox must still work, and the count must be unknown.
# It creates and deletes an account, so it runs only on throwaway CI machines.
set -euo pipefail
if [ "${GITHUB_ACTIONS:-}" != true ] || [ "$(uname -s)" != Darwin ]; then
    echo "$0 runs only on GitHub's macOS machines" >&2
    exit 1
fi
user=stanchtest
dir=$(mktemp -d /private/tmp/stanch-std.XXXXXX)
cleanup() {
    sudo sysadminctl -deleteUser "$user" >/dev/null 2>&1 || true
    rm -rf "$dir"
}
trap cleanup EXIT
sudo sysadminctl -addUser "$user" -password "$(uuidgen)" -home "/Users/$user" 2>/dev/null
sudo createhomedir -c -u "$user" >/dev/null 2>&1 || true
if id -Gn "$user" | tr ' ' '\n' | grep -qx admin; then
    echo "the test account is an administrator" >&2
    exit 1
fi
cp build/stanch "$dir/stanch"
chmod 755 "$dir" "$dir/stanch"
cd "$dir"
sudo -u "$user" -H env -u TMPDIR ./stanch selfcheck | tee "$dir/log"
[ "$(grep -c 'refusals (.*receipt says unknown' "$dir/log")" = 6 ] || {
    echo "expected every count to be unknown for a standard account" >&2
    exit 1
}
