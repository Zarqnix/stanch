#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Shows what the sandbox refuses while ordinary commands run. Needs an
# administrator account, because others cannot read the log.
set -uo pipefail
S=$(cd "$(dirname "$0")/../.." && pwd)/build/stanch
W=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/rf.XXXXXX")" && pwd -P)
trap 'rm -rf "$W"' EXIT
export HOME=$W/home
mkdir "$W/home" "$W/w" && cd "$W/w" && git init -q
echo 'int main(void){return 0;}' >t.c
show() {
    echo "--- $*"
    local from
    from=$(date +%s)
    "$@" >/dev/null 2>&1 # outside first, so that Apple's tool cache is filled
    local TIMEFORMAT='outside %Rs'
    time "$@" >/dev/null 2>&1
    TIMEFORMAT='inside %Rs'
    time "$S" run -- "$@" 2>&1 | grep -E 'at least|not known|refused:|rror' | head -4
    sleep 1
    /usr/bin/log show --style ndjson --start "@$from" --predicate \
        'processID == 0 AND senderImagePath ENDSWITH "/Sandbox" AND eventMessage CONTAINS "stanch-"' |
        python3 -c '
import collections, json, re, sys
seen = collections.Counter()
for line in sys.stdin:
    try: m = json.loads(line).get("eventMessage", "")
    except ValueError: continue
    if "canary-" in m: continue
    m = re.sub(r"\([0-9]+\)", "", m.split("\n")[0])
    seen[re.sub(r"stanch-[0-9a-f]{16}|/private/var/folders/\S*?/T/", "~", m)] += 1
for m, n in seen.most_common(14): print("%5d %s" % (n, m[:170]))'
}
show /usr/bin/true
show /bin/sh -c :
show git status
show /usr/bin/git status
show /usr/bin/python3 -c 'print(1)'
show cc -o t t.c
