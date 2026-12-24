#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs every check that one Linux machine can do, several at a time. Each check
# has its own build directory and log. A missing tool makes its check fail.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
LOGS=build/ci-logs
rm -rf "$LOGS"
mkdir -p "$LOGS"
MAKE=${MAKE:-make}
# The caller's job server cannot be shared with background processes.
unset MAKEFLAGS MFLAGS MAKELEVEL
export MAKE LOGS

one() {
    local name=$1 start=$SECONDS code=0
    case $name in
    gcc) $MAKE -j2 BUILD=build/gcc test ;;
    clang) $MAKE -j2 clang-build ;;
    fuzz) $MAKE -j3 fuzz-smoke ;;
    *) $MAKE -j2 "$name" ;;
    esac >"$LOGS/$name.log" 2>&1 || code=$?
    if [ "$code" = 0 ]; then
        printf 'pass  %-9s %3ds\n' "$name" $((SECONDS - start))
    else
        printf 'FAIL  %-9s %3ds  last lines of %s:\n' "$name" $((SECONDS - start)) "$LOGS/$name.log"
        tail -n 25 "$LOGS/$name.log" | sed 's/^/      /'
    fi
    return "$code"
}
export -f one

if printf '%s\n' asan fuzz tidy analyze coverage gcc clang lint |
    xargs -P "${CI_JOBS:-4}" -I{} bash -c 'one {}'; then
    echo "make ci: all checks passed"
else
    echo "make ci: FAILED" >&2
    exit 1
fi
