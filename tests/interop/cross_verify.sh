#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# cross_verify.sh <dir> <count>: checks the receipts made by produce.sh on each platform.
set -euo pipefail
cd "$(dirname "$0")/../.."
count=0
for d in "$1"/*/; do
    d=${d%/}
    r=$d/stanch_receipt.json
    [ ! -d "$d/dot-stanch" ] || mv "$d/dot-stanch" "$d/.stanch"
    build/stanch verify "$r" --chain-root "$(cat "$d/root")" >/dev/null
    # Change one character in the middle of the payload.
    sed 's/"exit_code":0/"exit_code":1/' "$r" >"$d/tampered.json"
    ! cmp -s "$r" "$d/tampered.json" || { echo "nothing was altered in $r" >&2; exit 1; }
    code=0
    build/stanch verify "$d/tampered.json" >/dev/null || code=$?
    [ "$code" = 1 ] || { echo "$d: a tampered receipt gave exit $code" >&2; exit 1; }
    echo "ok   $(basename "$d"): valid receipt accepted, tampered receipt rejected"
    count=$((count + 1))
done
[ "$count" = "$2" ] || { echo "checked $count platforms, expected $2" >&2; exit 1; }
