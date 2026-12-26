#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs every test_*.sh at the same time, or only the named ones. They share nothing.
# A test that takes longer than TEST_LIMIT seconds has failed: this shows what it was
# waiting for, because a hang that is only repeated can never be explained.
set -euo pipefail
cd "$(dirname "$0")"
[ $# -gt 0 ] || set -- test_*.sh
limit=${TEST_LIMIT:-840}

# show_stuck <pid>: the processes below a test, and where the last of them is waiting
show_stuck() {
    local list=$1 found=$1 all pid
    all=$(ps -axo pid=,ppid=,stat=,etime=,command=)
    while [ -n "$found" ]; do
        found=$(awk -v parents=" $found " 'index(parents, " " $2 " ") { printf "%s ", $1 }' <<<"$all")
        list="$list $found"
    done
    awk -v wanted=" $list " 'index(wanted, " " $1 " ")' <<<"$all" | cut -c1-200 >&2
    for pid in $list; do
        case $(ps -o command= -p "$pid" 2>/dev/null) in *stanch* | *mkreceipt* | git*) ;; *) continue ;; esac
        if [ "$(uname -s)" = Darwin ]; then
            { sample "$pid" 1 || sudo -n sample "$pid" 1; } 2>/dev/null | sed -n '/Call graph/,/Binary Images/p' | head -n 60 >&2
        else
            echo "$pid waits in $(cat "/proc/$pid/wchan" 2>/dev/null), system call $(cat "/proc/$pid/syscall" 2>/dev/null)" >&2
        fi
    done
    # shellcheck disable=SC2086 # a list of numbers
    kill -9 $list 2>/dev/null || true
}

pids=()
for t in "$@"; do
    bash "$t" &
    pids+=($!)
done
failed=0
i=0
for t in "$@"; do
    p=${pids[$i]}
    i=$((i + 1))
    while kill -0 "$p" 2>/dev/null; do
        if [ "$SECONDS" -ge "$limit" ]; then
            echo "FAIL $t: not finished after $limit seconds" >&2
            show_stuck "$p"
            failed=1
            break
        fi
        sleep 1
    done
    wait "$p" || failed=1
done
[ "$failed" = 0 ] || echo "integration tests failed" >&2
exit "$failed"
