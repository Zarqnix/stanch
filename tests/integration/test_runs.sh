#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# What one run can leave behind for Stanch itself, or for the next run.
# shellcheck disable=SC2016 # single quotes: the shell inside the sandbox expands these
[ "$(uname -s)" != Linux ] || { TMPDIR=$HOME/.cache/stanch-test && mkdir -p "$TMPDIR"; }
. "$(dirname "$0")/lib.sh"
has_sandbox || { echo "skip $(basename "$0" .sh): no sandbox here"; exit 0; }

FAILED=0
die() {
    echo "FAIL [test_runs:${BASH_LINENO[*]: -2:1}] $*" >&2
    [ ! -s "$T/out" ] || tail -n 6 "$T/out" | sed 's/^/    /' >&2
    FAILED=$((FAILED + 1))
}
set +e
exec </dev/null
# within <seconds> <command...>: exit code 124 if it takes longer
within() {
    python3 -c '
import os, signal, subprocess, sys
p = subprocess.Popen(sys.argv[2:], start_new_session=True)
try: sys.exit(p.wait(float(sys.argv[1])) % 256)
except subprocess.TimeoutExpired: os.killpg(p.pid, signal.SIGKILL); p.wait(); sys.exit(124)' "$@"
}

# --- A policy path that an earlier run replaced by a link [R53] ---
mkdir -p "$HOME/work"
new_repo "$HOME/work/library"
new_repo "$HOME/work/app"
mkdir "$HOME/work/library/include"
echo x >"$HOME/work/library/include/x.h"
commit "$HOME/work/library" include
echo original >"$HOME/.bashrc"
printf '[filesystem]\nwrite = ["%s/work/library/include"]\n' "$HOME" >"$T/policy.toml"
cd "$HOME/work/app" || exit 1
expect 0 "receipt written" "$STANCH" run --policy "$T/policy.toml" -- /bin/sh -c "echo y >'$HOME/work/library/include/y.h'"
[ -e "$HOME/work/library/include/y.h" ] || die "the policy does not work at all"
cd "$HOME/work/library" || exit 1
expect 0 "receipt written" "$STANCH" run -- /bin/sh -c "mv include moved && ln -s '$HOME' include"
cd "$HOME/work/app" || exit 1
expect 64 "goes through the link" "$STANCH" run --policy "$T/policy.toml" -- /bin/sh -c "echo planted >>'$HOME/.bashrc'"
[ "$(cat "$HOME/.bashrc")" = original ] || die "a command wrote to the home directory"
# The same with a link further up.
printf '[filesystem]\nread = ["%s/work/library/include/docs"]\n' "$HOME" >"$T/policy2.toml"
mkdir "$HOME/docs"
expect 64 "goes through the link" "$STANCH" run --policy "$T/policy2.toml" -- true

# --- A policy file that a command can change or replace for the next run [R58] ---
new_repo "$HOME/work/config"
cd "$HOME/work/config" || exit 1
new_repo "$HOME/work/outer"
new_repo "$HOME/work/outer/nested"
mkdir -p tools "$HOME/.start" "$HOME/plain"
for dir in . tools "$HOME/work/outer/nested" "$HOME/.start" "$HOME/plain"; do
    for name in policy stanch; do printf '[network]\nmode = "none"\n' >"$dir/$name.toml"; done
done
commit . policies
top="put it at the top of the repository"
expect 64 "$top" "$STANCH" run --policy policy.toml -- true
expect 64 "$top" "$STANCH" run --policy tools/policy.toml -- true
# Its folder could be moved away, and one with another stanch.toml put in its place.
expect 64 "$top" "$STANCH" run --policy tools/stanch.toml -- true
expect 64 "$top" "$STANCH" run --policy "$HOME/work/config/tools/../tools/stanch.toml" -- true
cd "$HOME/work/outer/nested" || exit 1
expect 64 "$top" "$STANCH" run --policy stanch.toml -- true
cd "$HOME/work/app" || exit 1
expect 64 "$top" "$STANCH" run --policy ../config/policy.toml -- true # another repository
expect 0 "receipt written" "$STANCH" run --policy ../config/stanch.toml -- true
cd "$HOME/plain" || exit 1 # a workspace without Git
expect 64 "$top" "$STANCH" run --policy policy.toml -- true
expect 64 "$top" "$STANCH" mcp --policy policy.toml -- true
expect 0 "receipt written" "$STANCH" run --policy stanch.toml -- true
cd "$HOME/work/config" || exit 1
expect 0 "receipt written" "$STANCH" run --policy "$HOME/.start/policy.toml" -- true
git init -q "$HOME" # some people keep their settings in a repository
expect 0 "receipt written" "$STANCH" run --policy "$HOME/.start/policy.toml" -- true
rm -rf "$HOME/.git"
printf '[filesystem]\nwrite = ["~/.start"]\n' >"$HOME/.start/policy.toml"
expect 64 "$top" "$STANCH" run --policy "$HOME/.start/policy.toml" -- true
ln -s "$HOME/.start" linked
expect 64 "goes through the link" "$STANCH" run --policy linked/stanch.toml -- true
"$STANCH" run --policy stanch.toml -- /bin/sh -c 'echo "[network]" >stanch.toml; rm -f stanch.toml; mv tools/stanch.toml stanch.toml; mv stanch.toml away' >"$T/out" 2>&1
grep -q 'mode = "none"' stanch.toml || die "a command changed the policy"

# --- Files for which Git would wait for ever [R53] ---
new_repo "$HOME/work/pipes"
cd "$HOME/work/pipes" || exit 1
for name in .gitignore sub/.gitignore .gitattributes .git/objects/info/alternates .git/packed-refs; do
    expect 70 "is not an ordinary file" within 25 "$STANCH" run -- /bin/sh -c 'mkdir -p "$(dirname "$1")" && rm -f "$1" && mkfifo "$1"' - "$name"
    [ ! -e stanch_receipt.json ] || die "a receipt was written although the code could not be read"
    rm -f "$name"
done
expect 70 "is not an ordinary file" within 25 "$STANCH" run -- /bin/sh -c 'mkfifo pipe && ln -s ../pipe .git/packed-refs'
rm -f .git/packed-refs pipe
expect 0 "receipt written" within 25 "$STANCH" run -- mkfifo pipe # Git ignores this one
# A pipe that Git reads first, before any command runs, must not block the next run for ever.
rm -f pipe stanch_receipt.json

# --- Whoever reads the messages stops reading ---
for opt in "" --count-refusals; do
    rm -f stanch_receipt.json
    cat >"$T/closed.py" <<'PY'
import os, subprocess, sys
r, w = os.pipe()
command = [sys.argv[1], "run", *sys.argv[2:], "--", "/bin/sh", "-c", "sleep 0.5; echo x >>a.txt; exit 5"]
p = subprocess.Popen(command, stderr=w)
os.close(w)
os.read(r, 1)
os.close(r)
print("exit code", p.wait(60))
sys.exit(p.returncode != 5)
PY
    # shellcheck disable=SC2086 # no option, or one
    python3 "$T/closed.py" "$STANCH" $opt >"$T/out" 2>&1 || die "the exit code was lost with closed output"
    expect 0 "exit code 5" "$STANCH" verify stanch_receipt.json
done

# --- Refusals that were not counted [R55] ---
if [ "$(uname -s)" = Linux ]; then
    counts() { # counts <number> <python statements>: that many refusals
        expect 0 "stanch: $1 operations were refused" "$STANCH" run --count-refusals -- python3 -c "
import os, socket, ctypes
def refused(action):
    for _ in range(5):
        try: action()
        except OSError: continue
        raise SystemExit('not refused')
$2"
    }
    counts 5 'u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
refused(lambda: u.sendmsg([b"x"], [], 0, ("192.0.2.1", 9)))'
    counts 5 'f = os.open(".git/config", os.O_RDONLY)
refused(lambda: os.fchmod(f, 0o777))'
    if [ "$(uname -m)" = x86_64 ]; then
        # getpid by its 32-bit number: mov eax, 20; int 0x80; ret
        counts 5 'import mmap
m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
m.write(bytes([0xb8, 20, 0, 0, 0, 0xcd, 0x80, 0xc3]))
call = ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(m)))
for _ in range(5): assert call() == -38'
    fi
fi
[ "$FAILED" = 0 ] || { echo "test_runs: $FAILED failed, $PASS passed" >&2; exit 1; }
done_testing
