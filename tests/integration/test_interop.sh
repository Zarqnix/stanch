#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Stanch and the independent Python implementation must agree in both directions.
. "$(dirname "$0")/lib.sh"
# The independent implementation needs one Python package. tools/python-env.sh
# installs it into .tools/venv.
PY=python3
[ ! -x "$ROOT/.tools/venv/bin/python3" ] || PY=$ROOT/.tools/venv/bin/python3
"$PY" -c 'import cryptography' 2>/dev/null || {
    echo "FAIL [test_interop.sh] the Python package \"cryptography\" is missing: run tools/python-env.sh once" >&2
    exit 1
}
py() { "$PY" "$ROOT/tests/interop/receipt.py" "$@"; }

new_repo "$T/w"
receipt "$T/w" >/dev/null
expect 0 "valid" py verify "$T/w/stanch_receipt.json"

mkdir "$T/v"
py vectors "$T/v"
for f in "$ROOT/tests/vectors/receipts" "$T/v"; do
    for good in "$f"/valid*.json; do
        expect 0 "VALID" "$STANCH" verify "$good"
        expect 0 "valid" py verify "$good"
    done
done
expect 0 "refusal_count_min      1384" "$STANCH" verify "$T/v/valid-macos-minimum.json"
for f in "$ROOT/tests/vectors/receipts" "$T/v"; do
    expect 1 "signature does not match" "$STANCH" verify "$f/invalid-high-s.json"
    expect 1 "key_id does not match" "$STANCH" verify "$f/invalid-wrong-key-id.json"
    expect 1 "canonical" "$STANCH" verify "$f/invalid-not-canonical.json"
    expect 1 "INVALID" "$STANCH" verify "$f/invalid-off-curve.json"
    expect 1 "no sandbox was used" "$STANCH" verify "$f/invalid-no-sandbox.json"
    expect 1 "unknown sandbox backend" "$STANCH" verify "$f/invalid-unknown-backend.json"
    expect 1 "lower than refusal_count_min" "$STANCH" verify "$f/invalid-count-below-min.json"
    expect 1 "must be null on macos" "$STANCH" verify "$f/invalid-macos-exact-count.json"
    expect 1 "must be the same on linux" "$STANCH" verify "$f/invalid-linux-minimum.json"
    for bad in "$f"/invalid-*.json; do expect 1 "INVALID" py verify "$bad"; done
done
# Control and non-ASCII characters from a receipt never reach the terminal raw.
"$STANCH" verify "$T/v/valid.json" >"$T/out"
! LC_ALL=C grep -q '[^ -~]' "$T/out" || die "unescaped output"
# Both must reject every receipt that breaks a single rule, though it is well signed.
mkdir "$T/mutants"
py mutants "$T/w/stanch_receipt.json" "$T/mutants"
expect 0 "valid" py verify "$T/mutants/valid-resigned.json"
expect 0 "VALID" "$STANCH" verify "$T/mutants/valid-resigned.json"
for bad in "$T"/mutants/invalid-*.json; do
    expect 1 "INVALID" py verify "$bad"
    expect 1 "INVALID" "$STANCH" verify "$bad"
done
done_testing
