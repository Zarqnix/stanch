#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Do tools that need ptrace work inside?   tools.sh <counter> [readable path...]
set -uo pipefail
C=$1; shift
W=$(mktemp -d); mkdir "$W/w"
printf '#include <stdlib.h>\nint main(void){volatile char *p=malloc(9);p[0]=1;return 0;}\n' >"$W/w/leak.c"
printf 'int main(void){return 0;}\n' >"$W/w/clean.c"
cc -g -fsanitize=address -o "$W/w/leak" "$W/w/leak.c"
cc -g -fsanitize=address -o "$W/w/clean" "$W/w/clean.c"
roots=()
for p in /usr /bin /lib /lib64 /etc /proc /sys /dev "$@"; do [ -e "$p" ] && roots+=(-r "$p"); done
for mode in "bare" "confine -p" "confine" "count" "count -p"; do
    echo "--- $mode"
    # shellcheck disable=SC2086
    run() { (cd "$W/w" && "$C" -m $mode "${roots[@]}" -w "$W/w" -w /dev/null -- "$@" 2>&1); }
    run ./clean >"$W/o"; echo "leak check, clean program: exit $? $(grep -m1 -oE 'LeakSanitizer.*' "$W/o")"
    run ./leak >"$W/o"; echo "leak check, leaking program: exit $? $(grep -m1 -oE 'LeakSanitizer.*|detected memory leaks' "$W/o")"
    run strace -o "$W/w/t" true >"$W/o"; echo "strace: exit $? $(head -1 "$W/o" | cut -c1-90)"
    command -v gdb >/dev/null && { run gdb -q -batch -ex run ./clean >"$W/o"; echo "gdb: exit $? $(grep -iE 'exited normally|not permitted|warning: ptrace|cannot' "$W/o" | head -1 | cut -c1-100)"; }
done
rm -rf "$W"
