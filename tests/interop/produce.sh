#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# produce.sh <dir>: signs two chained receipts on this platform for others to check.
set -euo pipefail
cd "$(dirname "$0")/../.."
mkdir -p "$1"
out=$(cd "$1" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/w"
sign() { build/mkreceipt --key-dir "$tmp/key" --workspace "$tmp/w" "$@"; }
sign -- printf 'first "run" é 😀' >"$out/root"
sign --chain "$tmp/w/stanch_receipt.json" -- printf second >/dev/null
cp -R "$tmp/w/stanch_receipt.json" "$tmp/w/.stanch" "$out/"
# Artifact uploads leave out hidden directories.
mv "$out/.stanch" "$out/dot-stanch"
build/stanch --version >"$out/version.txt"
