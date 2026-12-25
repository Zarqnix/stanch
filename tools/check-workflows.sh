#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Checks the GitHub Actions workflows. A missing tool is an error, not a skip.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$PWD/.tools/actionlint:$PWD/.tools/zizmor:$PATH"
for tool in actionlint zizmor; do
    command -v "$tool" >/dev/null || {
        echo "$tool is missing: run 'make install-lint-tools'" >&2
        exit 1
    }
done
if grep -rnE '^[^#]*pull_request_target' .github; then
    echo "pull_request_target is not allowed" >&2
    exit 1
fi
if grep -rnE '^[^#]*uses: *[^./ ][^ ]*@' .github | grep -vE '@[0-9a-f]{40}( |$)'; then
    echo "every action must be pinned to a full commit SHA" >&2
    exit 1
fi
# The repository's settings allow only actions made by GitHub. One other action makes
# GitHub refuse the whole workflow, without running any of its jobs.
if grep -rnE '^[^#]*uses: *[^./ ]' .github | grep -vE 'uses: *(actions|github)/'; then
    echo "only actions made by GitHub are allowed" >&2
    exit 1
fi
# ci-ok is the only required check, so it must wait for every other job.
python3 - <<'PY'
import re
import sys
text = open(".github/workflows/ci.yml").read().split("\njobs:\n")[1]
jobs = set(re.findall(r"^  ([\w-]+):$", text, re.M))
needs = set(re.search(r"^  ci-ok:\n(?:    .*\n)*?    needs: \[([^\]]*)\]", text, re.M)[1]
            .replace("\n", " ").replace(" ", "").split(","))
missing = jobs - needs - {"ci-ok"}
if missing or needs - jobs:
    sys.exit(f"ci-ok must list exactly the other jobs; difference: {missing | (needs - jobs)}")
PY
actionlint
zizmor --offline --quiet .github
