#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Downloads the workflow linters into .tools/ and checks them against pinned hashes.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(uname -sm)" = "Linux x86_64" ] || {
    echo "only Linux x86_64 is supported; install actionlint and zizmor yourself" >&2
    exit 1
}
fetch() { # fetch <name> <sha256> <url>
    local archive=".tools/$1.tar.gz"
    mkdir -p ".tools/$1"
    curl -fsSL --retry 3 -o "$archive" "$3"
    echo "$2  $archive" | sha256sum --check --quiet
    tar -xzf "$archive" -C ".tools/$1"
    rm "$archive"
}
fetch actionlint 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 \
    https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz
fetch zizmor 3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43 \
    https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz
echo "installed actionlint and zizmor in .tools/"
