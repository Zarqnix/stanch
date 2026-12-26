#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# selfcheck-crowd.sh <stanch>: several self-checks at the same time. A busy Mac's log
# returns some events twice, which once made receipts claim too many refusals. One
# self-check on its own never showed that.
set -euo pipefail
stanch=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
pids=()
for i in 1 2 3 4; do
    "$stanch" selfcheck >"$work/$i" 2>&1 &
    pids+=($!)
done
failed=0
for i in 1 2 3 4; do
    wait "${pids[$((i - 1))]}" || { failed=1; cat "$work/$i"; }
done
[ "$failed" = 0 ] || { echo "selfcheck fails when several run at once" >&2; exit 1; }
cat "$work/1"
echo "selfcheck: 4 at the same time passed"
