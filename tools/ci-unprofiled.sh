#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# ci-unprofiled.sh <os>: on Ubuntu 24.04, a copy of Stanch without its AppArmor
# profile must refuse to run anything. Run this before "make install".
set -euo pipefail
stanch=$PWD/build/stanch
restricted=$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null || echo 0)
case $1 in
ubuntu-24.04*) [ "$restricted" = 1 ] || { echo "expected AppArmor to restrict user namespaces on $1" >&2; exit 1; } ;;
esac
[ "$restricted" = 1 ] || { echo "user namespaces are not restricted on $1: nothing to check"; exit 0; }
dir=$(mktemp -d)
cd "$dir"
code=0
"$stanch" run -- touch ran 2>err || code=$?
cat err
[ "$code" = 71 ] || { echo "exit $code, wanted 71" >&2; exit 1; }
grep -q "AppArmor" err || { echo "the message does not name the cause" >&2; exit 1; }
[ ! -e ran ] || { echo "the command was run" >&2; exit 1; }
[ ! -e stanch_receipt.json ] || { echo "a receipt was written" >&2; exit 1; }
"$stanch" selfcheck >out 2>&1 && { echo "selfcheck passed without a sandbox" >&2; exit 1; }
echo "ok   refused without the AppArmor profile, exit 71"
