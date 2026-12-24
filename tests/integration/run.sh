#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs every test_*.sh at the same time. They share nothing.
set -euo pipefail
cd "$(dirname "$0")"
pids=()
for t in test_*.sh; do
    bash "$t" &
    pids+=($!)
done
failed=0
for p in "${pids[@]}"; do wait "$p" || failed=1; done
[ "$failed" = 0 ] || echo "integration tests failed" >&2
exit "$failed"
