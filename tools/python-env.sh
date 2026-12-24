#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Installs the hash-pinned Python packages used by tests/interop, for CI on macOS.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 -m venv .tools/venv
.tools/venv/bin/pip install --quiet --disable-pip-version-check --only-binary :all: \
    --require-hashes -r tests/interop/requirements.txt
echo "$PWD/.tools/venv/bin" >>"${GITHUB_PATH:-/dev/null}"
