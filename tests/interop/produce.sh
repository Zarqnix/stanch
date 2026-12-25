#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# produce.sh <dir>: makes two chained receipts with real sandboxed runs on this
# platform, for the other platforms to check.
set -euo pipefail
cd "$(dirname "$0")/../.."
STANCH=${STANCH:-$PWD/build/stanch}
mkdir -p "$1"
out=$(cd "$1" && pwd)
tmp=$(cd "$(mktemp -d)" && pwd -P)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/w" "$tmp/home"
run() { (cd "$tmp/w" && HOME=$tmp/home "$STANCH" run "$@" >/dev/null); }
run -- printf 'first "run" é 😀'
python3 -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' \
    "$tmp/w/stanch_receipt.json" >"$out/root"
run --chain stanch_receipt.json -- printf second
cp -R "$tmp/w/stanch_receipt.json" "$tmp/w/.stanch" "$out/"
# Artifact uploads leave out hidden directories.
mv "$out/.stanch" "$out/dot-stanch"
"$STANCH" --version >"$out/version.txt"
