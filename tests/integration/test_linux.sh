#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Containment on Linux: ordinary work succeeds, and escapes are refused.
# shellcheck disable=SC2016 # single quotes: the shell inside the sandbox expands these
# Not in /tmp, because the sandbox has its own, and not in this repository.
TMPDIR=$HOME/.cache/stanch-test
mkdir -p "$TMPDIR"
. "$(dirname "$0")/lib.sh"
[ "$(uname -s)" = Linux ] || { echo "skip $(basename "$0" .sh): not Linux"; exit 0; }
has_sandbox || { echo "skip $(basename "$0" .sh): no sandbox here: $(grep -m1 refused "$T/out" | cut -c1-120)"; exit 0; }

# Report every failure instead of stopping at the first.
FAILED=0
die() {
    echo "FAIL [test_linux:${BASH_LINENO[*]: -2:1}] $*" >&2
    [ ! -s "$T/out" ] || head -n 12 "$T/out" | sed 's/^/    /' >&2
    FAILED=$((FAILED + 1))
}
set +e
W=$HOME/project
new_repo "$W"
cd "$W" || exit 1
run() { "$STANCH" run -- "$@"; }
exec </dev/null # so that nothing can wait for an answer
sh_in() { run /bin/sh -c "$1"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/stanch_receipt.json" "$1"; }
ok() { PASS=$((PASS + 1)); }
# allowed <shell command>: must work inside the sandbox
allowed() { expect 0 "receipt written" sh_in "$1"; }
# fails <pattern> <shell command>: must fail with such a message
fails() {
    local code=0
    sh_in "$2" >"$T/out" 2>&1 || code=$?
    [ "$code" != 0 ] || die "worked inside the sandbox: $2"
    grep -q "receipt written" "$T/out" || die "no receipt: $2"
    grep -qiE "$1" "$T/out" || die "failed for another reason: $2"
    ok
}
denied() { fails "not permitted|denied|read-only|busy" "$1"; }
# The path is not part of the sandbox's file system at all.
absent() { fails "no such file|denied" "$1"; }

# --- Ordinary work ---
allowed 'echo hi >new.txt && cat new.txt && mkdir -p a/b && mv new.txt a/b/ && rm a/b/new.txt'
allowed 'echo x >"$TMPDIR/scratch" && cat /tmp/scratch && echo x >/dev/shm/a && echo x >/var/tmp/a'
allowed 'ls -la . >/dev/null && find . >/dev/null && id >/dev/null && date >/dev/null && ps aux >/dev/null'
allowed 'echo change >>a.txt && git status --short && git diff >/dev/null && git add -A && git commit -qm inside && git log -1 --format=%an | grep -q Test'
files=$(git show --name-only --format= HEAD | grep -vE '^(\.stanch/receipts/[0-9a-f]{64}\.json|stanch_receipt\.json)$')
[ "$files" = a.txt ] || die "the commit has other files: $files" # besides earlier receipts
allowed 'python3 -c "import subprocess, tempfile, threading, multiprocessing; tempfile.mkstemp(); subprocess.run([\"true\"]); t = threading.Thread(target=print); t.start(); t.join(); multiprocessing.Lock()"'
# The compiler may be somewhere that the sandbox does not show, as in a home directory.
if sh_in 'command -v cc' >/dev/null 2>&1; then
    allowed 'printf "int main(void){return 0;}" >t.c && cc -o t t.c && ./t && rm t t.c'
else
    echo "note: no compiler inside the sandbox, so compiling there was not tried"
fi
allowed '[ "$(pwd)" = "'"$W"'" ] && [ "$(id -u)" = "'"$(id -u)"'" ]'
expect 3 "receipt written" sh_in 'exit 3'
[ "$(field exit_code)" = 3 ] || die "wrong exit code in the receipt"
expect 127 "cannot run" run no-such-command
expect 126 "cannot run" run ./a.txt
expect 143 "receipt written" sh_in 'kill -TERM $$'
expect 137 "receipt written" sh_in 'kill -KILL 0'
mkdir -p sub/dir
(cd sub/dir && run /bin/sh -c '[ "$(basename "$(pwd)")" = dir ] && touch here') >"$T/out" 2>&1 || die "did not start in the current directory"
[ -e sub/dir/here ] || die "wrong working directory"
# Files redirected from and to places outside the workspace.
echo from-outside >"$T/input"
run cat <"$T/input" >"$T/output" 2>"$T/out" || die "cat failed with redirected files"
[ "$(cat "$T/output")" = from-outside ] || die "redirected output was lost"
# A server for local tests, which nobody outside can reach.
allowed 'python3 -c "
import socket
s = socket.create_server((\"127.0.0.1\", 0)); c = socket.create_connection(s.getsockname(), 5); s.accept()[0].sendall(b\"x\"); assert c.recv(1) == b\"x\""'

# --- Counting is off unless asked for, and then exact ---
allowed 'cat /etc/shadow; grep -q "^TracerPid:[[:space:]]*0$" /proc/self/status'
[ "$(field refusal_count) $(field refusal_count_min)" = "None None" ] || die "a count was signed that nobody asked for"
count() { # count <number> <shell command>
    "$STANCH" run --count-refusals -- /bin/sh -c "$2" >"$T/out" 2>&1
    [ "$(field refusal_count) $(field refusal_count_min)" = "$1 $1" ] || die "counted $(field refusal_count), not $1: $2"
    grep -q "$1 operations were refused" "$T/out" || die "the count was not reported: $2"
    ok
}
count 0 'true'
# A command that ends at once must not be faster than the counting.
quick=0
for _ in $(seq 40); do
    "$STANCH" run --count-refusals -- true >"$T/out" 2>&1
    [ "$(field refusal_count)" = 0 ] || quick=$((quick + 1))
done
[ "$quick" = 0 ] || die "$quick of 40 quick commands were not counted as 0"
ok
count 1 'cat /etc/shadow'
count 3 'echo x >/usr/x; mkdir /etc/y; rm -f /usr/bin/env'
# The shell opens these files itself. Some versions of cat look a file up first and
# give up there, and look-ups are not counted.
count 20 'for i in 1 2 3 4 5 6 7 8 9 10; do (true <~/.ssh/id; true <~/.aws/x) & done; wait'
count 2 'python3 -c "
import ctypes, socket
libc = ctypes.CDLL(None); assert libc.unshare(0x10000000) == -1
try: socket.create_connection((\"192.0.2.1\", 80), 2)
except OSError: pass"'
"$STANCH" run --count-refusals -- /bin/sh -c 'exit 5' >"$T/out" 2>&1
[ $? = 5 ] || die "counting changed the exit code"

# --- Environment ---
SECRET_TOKEN=abc123 expect 0 "receipt written" sh_in '[ -z "${SECRET_TOKEN:-}" ] && [ -n "$HOME" ]'
printf '[environment]\npass = ["SECRET_TOKEN", "LD_PRELOAD"]\n' >"$T/env.toml"
SECRET_TOKEN=abc123 expect 0 "receipt written" "$STANCH" run --policy "$T/env.toml" -- /bin/sh -c '[ "$SECRET_TOKEN" = abc123 ]'
# The caller's environment cannot be read from Stanch's own processes either.
SECRET_TOKEN=abc123 expect 0 "receipt written" sh_in '! cat /proc/[0-9]*/environ 2>/dev/null | tr "\0" "\n" | grep SECRET_TOKEN'
# A library that the policy passes on is loaded by the command, and not by the
# part of Stanch that sets up the sandbox.
printf '#include <stdio.h>\n#include <stdlib.h>\n#include <unistd.h>\n__attribute__((constructor)) static void f(void) { FILE *x = fopen(getenv("OUT"), "w"); if (x) fclose(x); }\n' >lib.c
cc -shared -fPIC -o lib.so lib.c
printf '[environment]\npass = ["OUT"]\n' >"$T/out.toml"
printf '[environment]\npass = ["OUT", "LD_PRELOAD"]\n' >"$T/lib.toml"
OUT=$T/escaped expect 0 "receipt written" "$STANCH" run --policy "$T/lib.toml" -- /bin/sh -c "LD_PRELOAD=$W/lib.so /bin/true"
[ ! -e "$T/escaped" ] || die "a library from the workspace ran outside"
rm lib.c lib.so

# --- Protected files ---
echo SECRET=1 >.env
echo SECRET=1 >.env.local
echo SAMPLE=1 >.env.example
echo SECRET=1 >sub/dir/.env
echo SECRET=1 >real-secrets
ln -s real-secrets .env.link
ln .env hard-link
mkdir -p venv/.env && echo SECRET=1 >venv/.env/x
for f in .env .env.local .env.example sub/dir/.env ./sub/../.env .env.link real-secrets hard-link venv/.env/x \
    "/proc/self/cwd/.env" "/proc/1/root$W/.env"; do denied "cat '$f'"; done
fails "cross-device|denied" 'ln .env copy && cat copy'
denied 'cp .env copy'
denied 'mv .env copy && cat copy'
denied 'chmod 644 .env && cat .env'
denied 'echo x >>.env'
denied 'rm -f .env'
denied 'mv sub/dir moved && cat moved/.env'
[ "$(cat .env)" = SECRET=1 ] || die ".env was changed"
[ ! -d moved ] || mv moved sub/dir
printf '[filesystem]\nallow_env_templates = [".env.example"]\n' >"$T/tpl.toml"
expect 0 "SAMPLE=1" "$STANCH" run --policy "$T/tpl.toml" -- cat .env.example
expect 1 "denied" "$STANCH" run --policy "$T/tpl.toml" -- cat .env.local

# --- Outside the workspace ---
mkdir -p "$HOME/.ssh" "$HOME/docs"
for d in .aws .gnupg .kube; do
    mkdir "$HOME/$d" && echo key >"$HOME/$d/secret"
    denied "cat '$HOME/$d/secret'"
done
echo key >"$HOME/.ssh/id"
echo doc >"$HOME/docs/note"
echo out >"$T/outside"
ln -s "$HOME/.ssh/id" key-link
denied "cat '$HOME/.ssh/id'"
denied "ls '$HOME/.ssh'"
denied "cat key-link"
denied "ls '$HOME'"
absent "cat '$HOME/docs/note'"
absent "cat '$T/outside'"
absent "cat /proc/1/root$T/outside"
denied "cat /proc/1/environ"
absent "ls /run/user"
absent "ls /var/log"
absent "ls /sys/kernel"
absent "cat /boot/grub/grub.cfg"
denied "echo x >'$HOME/new'"
denied "echo x >>/etc/hosts"
denied "echo x >/usr/x"
denied "echo x >/x"
denied "echo 1 >/proc/sys/kernel/randomize_va_space"
denied "echo x >/proc/self/oom_score_adj"
# Files and directories that the caller had open.
run /bin/sh -c 'cat <&7' 7<"$T/outside" >"$T/out" 2>&1 && die "an inherited file was readable"
run python3 -c 'import os; print(os.read(os.open("docs/note", os.O_RDONLY, dir_fd=7), 9))' 7<"$HOME" >"$T/out" 2>&1 && die "an inherited directory led outside"
grep -q "Bad file descriptor" "$T/out" || die "the inherited directory failed for another reason"
ok
# Input and output stay open, because the user redirected them. Landlock still
# refuses to go on from there.
run python3 -c 'import os; print(os.read(os.open("docs/note", os.O_RDONLY, dir_fd=3), 9))' 3<&0 <"$HOME" >"$T/out" 2>&1 && die "an inherited directory led outside"
run /bin/sh -c 'cd /proc/self/fd/0 && cat docs/note' <"$HOME" >"$T/out" 2>&1 && die "an inherited directory led outside"
grep -q "Permission denied" "$T/out" || die "the inherited directory failed for another reason"
ok
# What the command does to its own /tmp stays there.
expect 0 "receipt written" sh_in 'echo x >/tmp/stanch-leak'
[ ! -e /tmp/stanch-leak ] || die "/tmp is shared"
printf '[filesystem]\nread = ["~/docs"]\nwrite = ["%s/extra"]\n' "$T" >"$T/more.toml"
mkdir "$T/extra"
echo SECRET=1 >"$T/extra/.env"
expect 0 "doc" "$STANCH" run --policy "$T/more.toml" -- cat "$HOME/docs/note"
expect 0 "receipt written" "$STANCH" run --policy "$T/more.toml" -- /bin/sh -c "echo x >'$T/extra/f'"
[ -e "$T/extra/f" ] || die "a writable path was not writable"
expect 1 "Read-only" "$STANCH" run --policy "$T/more.toml" -- sh -c "echo x >'$HOME/docs/note' || exit 1"
expect 1 "denied" "$STANCH" run --policy "$T/more.toml" -- cat "$T/extra/.env"
# Neither the whole home directory nor a link unlocks the secrets in it.
printf '[filesystem]\nread = ["~/docs", "%s"]\n' "$HOME/.ssh" >"$T/ssh.toml"
expect 64 "would expose" "$STANCH" run --policy "$T/ssh.toml" -- cat "$HOME/.ssh/id"
ln -s "$HOME/.ssh" "$T/innocent"
printf '[filesystem]\nread = ["%s/innocent"]\n' "$T" >"$T/link.toml"
expect 64 "goes through the link" "$STANCH" run --policy "$T/link.toml" -- cat "$HOME/.ssh/id"
ln -s "$HOME/docs" "$T/docs-link"
printf '[filesystem]\nread = ["%s/docs-link"]\n' "$T" >"$T/link2.toml"
expect 64 "Write the real path instead: $HOME/docs" "$STANCH" run --policy "$T/link2.toml" -- cat "$T/docs-link/note"
printf '[filesystem]\nread = ["%s/missing"]\n' "$T" >"$T/missing.toml"
expect 71 "does not exist" "$STANCH" run --policy "$T/missing.toml" -- true
# The signing key.
[ -s "$HOME/.config/stanch/key.pem" ] || die "no key was created"
denied "cat '$HOME/.config/stanch/key.pem'"
printf '[filesystem]\nread = ["~/.config"]\n' >"$T/config.toml"
expect 64 "would expose" "$STANCH" run --policy "$T/config.toml" -- cat "$HOME/.config/stanch/key.pem"

# --- Files that make other tools run programs ---
new_repo nested
mkdir -p .claude nested/.vscode
echo '{}' >nested/.mcp.json
cfg=$(sha256 .git/config)
denied 'git config core.fsmonitor ./evil'
denied 'echo x >>.git/config'
denied 'echo x >.git/hooks/pre-commit'
denied 'echo x >.git/config.worktree'
denied 'mv .git gone'
denied 'mv .git/hooks gone'
denied 'rm -rf .git/hooks && mkdir .git/hooks && touch .git/hooks/post-checkout'
fails 'cross-device|denied|not permitted|read-only' 'ln .git/config c && echo x >>c'
denied 'echo x >>nested/.git/config'
denied 'mv nested/.git nested/gone'
denied 'git remote add x https://example.com/x.git'
denied 'echo x >.vscode/tasks.json'
denied 'mkdir .idea/x'
denied 'echo x >nested/.vscode/tasks.json'
denied 'echo x >>nested/.mcp.json'
denied 'echo x >.claude/settings.json'
denied 'mv .claude gone'
denied 'echo x >.mcp.json'
denied 'rm -f .mcp.json'
denied 'mkdir -p .stanch/receipts/x'
denied 'echo {} >stanch_receipt.json'
denied 'echo x >stanch.toml'
allowed 'echo x >.claude/notes.md && [ "$(cat .mcp.json)" = "{}" ]'
[ "$cfg" = "$(sha256 .git/config)" ] || die ".git/config was changed"
# Nothing that Stanch created for the run is left.
for f in .vscode .idea .mcp.json stanch.toml .claude/settings.json .git/modules .git/worktrees .git/config.worktree; do
    [ ! -e "$f" ] || die "$f was left behind"
done
# Deeper down, new names cannot be refused. They are made harmless afterwards, and
# the run gets no receipt, so that no merge gate accepts it.
old=$(sha256 stanch_receipt.json)
expect 70 "no receipt was written" sh_in 'mkdir -p deep/.vscode && echo x >deep/.vscode/tasks.json && git init -q deep/repo && echo x >.git/commondir'
grep -q "deep/.vscode, which other programs would act on" "$T/out" || die "the planted file was not named"
! grep -q "receipt written" "$T/out" || die "a receipt was written for a run that planted files"
[ "$old" = "$(sha256 stanch_receipt.json)" ] || die "the earlier receipt was replaced"
if [ -e deep/.vscode ] || [ -e deep/repo/.git ] || [ -e .git/commondir ]; then die "a planted file is still active"; fi
[ -e deep/.vscode.stanch-blocked/tasks.json ] || die "the renamed file is missing"
rm -rf deep .git/commondir.stanch-blocked
"$STANCH" run --count-refusals -- /bin/sh -c 'mkdir -p deep && echo "{}" >deep/.mcp.json' >"$T/out" 2>&1
if [ $? != 70 ] || [ ! -e deep/.mcp.json.stanch-blocked ]; then die "planting was accepted while counting"; fi
rm -rf deep
# The same holds in every other directory that a policy makes writable.
expect 70 "no receipt was written" "$STANCH" run --policy "$T/more.toml" -- /bin/sh -c "mkdir '$T/extra/.vscode'"
[ -d "$T/extra/.vscode.stanch-blocked" ] || die "a planted directory outside the workspace is still active"
# Ordinary new files, a new .env and notes for an agent are not planting.
allowed 'mkdir -p deep/.claude && echo x >deep/.claude/notes.md && echo A=1 >deep/.env && echo x >deep/vscode'
rm -rf deep
# Outside a repository, nobody may start one.
mkdir "$HOME/plain"
(cd "$HOME/plain" && run git init) >"$T/out" 2>&1 && die "git init worked at the top"
[ ! -e "$HOME/plain/.git" ] || die ".git was left behind"

# A Git directory that the rules would not recognise.
git init -q --separate-git-dir "$HOME/odd/settings" "$HOME/odd"
(cd "$HOME/odd" && expect 71 "cannot be protected" run touch odd-ran; [ ! -e odd-ran ]) || die "ran with an unprotected Git directory"
# Git runs once more after the command, to hash the changes. Filters are the user's
# own programs, but the command decides what they get to see.
cat >"$T/filter.sh" <<FILTER
#!/bin/sh
exec 2>>"$T/filter.log"
echo ran >&2
echo x >"$T/filter-wrote"; cat "$HOME/.config/stanch/key.pem" >&2
python3 -c 'import socket; socket.create_connection(("127.0.0.1", 1), 2)'
exec cat
FILTER
chmod +x "$T/filter.sh"
git config --global filter.odd.clean "$T/filter.sh"
touch "$T/filter.log" && chmod 666 "$T/filter.log"
expect 0 "receipt written" sh_in 'echo "*.odd filter=odd" >.gitattributes && echo data >x.odd'
[ ! -e "$T/filter-wrote" ] || die "a Git filter could write outside after the run"
! grep -q "PRIVATE KEY" "$T/filter.log" || die "a Git filter could read the signing key"
git config --global --unset filter.odd.clean
rm .gitattributes x.odd

# --- Tools that watch other programs work, unless Stanch counts ---
printf '#include <stdlib.h>\nint main(int c, char **v) { (void)v; volatile char *p = malloc(9); p[0] = 1; if (c < 2) free((void *)p); p = NULL; return 0; }\n' >leak.c
if cc -g -fsanitize=address -o leak leak.c 2>/dev/null && ./leak; then
    allowed './leak'
    fails "detected memory leaks" './leak x'
    count_code=0
    "$STANCH" run --count-refusals -- ./leak >"$T/out" 2>&1 || count_code=$?
    [ "$count_code" != 0 ] || echo "note: the leak check works while counting; the documentation says it does not"
else
    echo "note: no AddressSanitizer here, so its leak check was not tried"
fi
rm -f leak leak.c
if command -v strace >/dev/null; then allowed 'strace -o /tmp/trace true && grep -q execve /tmp/trace'; fi

# --- Network ---
python3 -c '
import socket, sys, threading
t = socket.create_server(("127.0.0.1", 0)); print(t.getsockname()[1], flush=True)
u = socket.socket(socket.AF_UNIX); u.bind(sys.argv[1]); u.listen()
a = socket.socket(socket.AF_UNIX); a.bind("\0" + sys.argv[2]); a.listen()
def serve(s):
    while True: s.accept()[0].sendall(b"hello\n")
for s in (t, u, a): threading.Thread(target=serve, args=(s,)).start()' "$W/socket" "stanch-test-$$" >"$T/port" &
server=$!
disown
trap 'kill $server 2>/dev/null; chmod -R u+rwX "$T"; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
port=$(cat "$T/port")
connect="python3 -c 'import socket; print(socket.create_connection((\"127.0.0.1\", $port), 5).recv(9))'"
fails "refused" "$connect"
fails "unreachable" "python3 -c 'import socket; socket.create_connection((\"192.0.2.1\", 80), 5)'"
fails "unreachable" "python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"x\", (\"192.0.2.1\", 53))'"
fails "unreachable" "python3 -c 'import socket; socket.create_connection((\"2001:db8::1\", 80), 5)'"
abstract="python3 -c 'import socket; s = socket.socket(socket.AF_UNIX); s.connect(\"\\0stanch-test-$$\"); print(s.recv(9))'"
fails "refused|not permitted" "$abstract"
denied "python3 -c 'import socket; socket.socket(socket.AF_VSOCK)'"
expect 0 "hello" "$STANCH" run --net=allow -- /bin/sh -c "$connect"
[ "$(field network_mode)" = allow ] || die "wrong network mode"
expect 0 "receipt written" "$STANCH" run --net=allow -- cat /etc/resolv.conf

# --- Namespaces, privileges and other processes ---
denied 'unshare -Ur true'
denied 'unshare -m true'
fails 'not permitted|denied|must be superuser|failed' 'mount -t tmpfs none /tmp'
fails 'not permitted|denied|must be superuser|failed' 'umount /proc'
fails 'no new privileges|not permitted|must be owned|effective uid' 'sudo -n true'
allowed 'grep -q "^CapEff:[[:space:]]*0*$" /proc/self/status && grep -q "^CapBnd:[[:space:]]*0*$" /proc/self/status && grep -q "^NoNewPrivs:[[:space:]]*1$" /proc/self/status'
allowed '[ "$(ls -d /proc/[0-9]* | wc -l)" -lt 9 ]'
sleep 60 &
victim=$!
disown
fails "no such process" "kill -9 $victim"
kill -0 "$victim" || die "a process outside was killed"
kill "$victim"
allowed 'kill -9 1; sleep 0.1; true' # process 1 is not affected
expect 0 "receipt written" sh_in 'sleep 30 & kill -9 -1; wait; true' # only its own

# --- Nothing survives the run ---
mark=98765$$ # also a number of seconds
allowed "(sleep $mark & sleep $mark &); nohup sleep $mark >/dev/null 2>&1 & true"
cat >daemon.py <<PY
import os, signal, sys, time
if os.fork(): os.waitpid(-1, 0); sys.exit()
os.setsid()
if os.fork(): os._exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.signal(signal.SIGHUP, signal.SIG_IGN)
open("p3", "w").write("$mark")
time.sleep(300)
PY
allowed "python3 daemon.py $mark; for i in \$(seq 100); do [ -s p3 ] && exit 0; sleep 0.1; done; exit 1"
"$STANCH" run --count-refusals -- /bin/sh -c "rm p3; python3 daemon.py $mark; while [ ! -s p3 ]; do sleep 0.1; done" >"$T/out" 2>&1 || die "failed with counting"
! pgrep -f "$mark" >/dev/null || die "a process outlived the run: $(pgrep -af "$mark")"
# The command must not start another program right after it has written p4: dash, the
# /bin/sh of Ubuntu, can lose a signal at that moment, with or without Stanch.
start_and_signal() { # start_and_signal <signal> <command...>: sends it once the command runs
    rm -f p4
    python3 -c '
import signal, subprocess, sys, time, os
signal.signal(signal.SIGINT, signal.default_int_handler)
p = subprocess.Popen(sys.argv[2:])
end = time.time() + 30
while not (os.path.exists("p4") and os.path.getsize("p4")):
    if p.poll() is not None or time.time() > end: p.kill(); sys.exit("the command did not start")
    time.sleep(0.05)
p.send_signal(getattr(signal, "SIG" + sys.argv[1]))
sys.exit(p.wait(60) % 256)' "$@" >"$T/out" 2>&1
}
for opt in "" "--count-refusals"; do
    for sig in INT TERM HUP; do
        # shellcheck disable=SC2086
        start_and_signal "$sig" "$STANCH" run $opt -- /bin/sh -c "sleep $mark & echo x >p4; exec sleep $mark" && die "SIG$sig was ignored"
        grep -q "receipt written" "$T/out" || die "no receipt after SIG$sig"
        ok
    done
    # A program that tidies up gets the time to do so.
    # shellcheck disable=SC2086
    start_and_signal TERM "$STANCH" run $opt -- /bin/sh -c 'trap "sleep 1; echo tidy >p5; exit 9" TERM; echo x >p4; while :; do sleep 0.1; done'
    if [ $? != 9 ] || [ ! -e p5 ]; then die "the command could not tidy up"; fi
    rm -f p5
    # Even SIGKILL leaves nothing running.
    # shellcheck disable=SC2086
    start_and_signal KILL "$STANCH" run $opt -- /bin/sh -c "echo x >p4; exec sleep $mark"
    sleep 0.5
    ! pgrep -f "$mark" >/dev/null || die "a process outlived SIGKILL: $(pgrep -af "$mark")"
done
chmod -R u+rwX "$TMPDIR" && rm -rf "${TMPDIR:?}"/stanch-* # after SIGKILL nobody could
for f in .vscode .idea .mcp.json stanch.toml .stanch/none .git/modules .git/worktrees .git/config.worktree; do rm -rf "$f"; done
run true >"$T/out" 2>&1
[ -z "$(ls -A "$TMPDIR")" ] || die "temporary files were left behind: $(ls -A "$TMPDIR")"

# --- Terminal ---
cat >"$T/terminal.py" <<'PY'
"""terminal.py <keys to type once "ready" appears, or ""> <command...>: on a new terminal"""
import os, pty, signal, sys, time
keys, sent, stops, seen = sys.argv[1].encode().decode("unicode_escape").encode(), False, 0, b""
pid, fd = pty.fork()
if pid == 0: os.execvp(sys.argv[2], sys.argv[2:])
os.set_blocking(fd, False)
end = time.time() + 40
while time.time() < end:
    try: seen += os.read(fd, 4096)
    except BlockingIOError: time.sleep(0.02)
    except OSError: pass
    if keys and not sent and b"ready" in seen: time.sleep(0.3); os.write(fd, keys); sent = True
    w, status = os.waitpid(pid, os.WNOHANG | os.WUNTRACED)
    if w and os.WIFSTOPPED(status): stops += 1; time.sleep(0.2); os.kill(pid, signal.SIGCONT)
    elif w:
        try:
            while True: seen += os.read(fd, 4096)
        except OSError: pass
        break
else: os.kill(pid, signal.SIGKILL); print("TOOK TOO LONG")
sys.stdout.write(seen.decode(errors="replace")); print(f"stops: {stops}")
sys.exit(os.waitstatus_to_exitcode(status) % 256)
PY
cat >sti.py <<'PY'
import fcntl, sys, termios
fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8)
try: fcntl.ioctl(0, termios.TIOCSTI, b"x")
except OSError as e: print("typing refused", e); sys.exit(0 if e.errno == 1 else 8)
print("TYPED INTO THE TERMINAL"); sys.exit(9)
PY
term() { python3 "$T/terminal.py" "$@"; }
expect 0 "typing refused" term "" "$STANCH" run -- python3 sti.py
expect 0 "is a terminal" term "" "$STANCH" run -- /bin/sh -c '[ -t 0 ] && stty -a >/dev/null && echo is a terminal'
for opt in "--net=none" "--count-refusals"; do
    expect 130 "stops: 0" term '\x03' "$STANCH" run "$opt" -- /bin/sh -c 'echo ready; exec sleep 30'
    expect 0 "stops: 1" term '\x1a' "$STANCH" run "$opt" -- /bin/sh -c 'echo ready; sleep 2; echo finished'
    grep -q finished "$T/out" || die "the command did not go on after Ctrl-Z"
    expect 0 "interactive" term "" "$STANCH" run "$opt" -- bash --norc -ic 'sleep 0.1 & wait; echo interactive'
    ! grep -q "job control" "$T/out" || die "shells cannot manage jobs"
done

# --- Fail closed ---
if [ "$STANCH" != "$BUILD/stanch" ]; then # needs a copy that is visible inside
    expect 71 "refused" run "$STANCH" run -- touch nested-ran
fi
[ ! -e nested-ran ] || die "ran inside another sandbox"
# TMPDIR inside the workspace would put the private directory within reach.
mkdir ws-tmp
TMPDIR=$W/ws-tmp expect 71 "not blocked" "$STANCH" run -- touch tmp-ran
[ ! -e tmp-ran ] || die "ran although a check failed"
expect 71 "no valid plan" "$STANCH" __enter 1 1 1 -
expect 71 "refused" "$STANCH" __unknown

# Every step that sets up the sandbox is made to fail, one at a time. The command
# must never start. If the step belongs to Stanch's own Git commands afterwards,
# there must be no receipt instead (70).
one_step() {
    local n=$1 d=$T/steps/$1 code=0
    mkdir -p "$d/home" "$d/tmp" "$d/w"
    cd "$d/w" || return
    HOME=$d/home TMPDIR=$d/tmp "$BUILD/failstep" "$n" "$d/call" "$STANCH" run -- touch ran >"$d/out" 2>&1 || code=$?
    echo "$n $(cat "$d/call") $code $([ -e ran ] && echo ran || echo not-run)"
}
export -f one_step
export BUILD STANCH T
total=0
if [ -n "${SKIP_STEPS:-}" ]; then
    echo "     setup steps were not failed in turn, as requested"
    echo "0 none 0 ran" >"$T/steps.txt"
    PASS=$((PASS - 1))
elif [ "$(one_step 0)" != "0 none 0 ran" ]; then
    die "the step tool does not work: $(cat "$T/steps/0/out")"
fi
while ! grep -qs " none " "$T/steps.txt" && [ "$total" -lt 2000 ]; do
    seq $((total + 1)) $((total + 60)) | xargs -P 4 -I{} bash -c 'one_step {}' >>"$T/steps.txt"
    total=$((total + 60))
done
bad=$(awk '$2 != "none" && !($4 == "not-run" && $3 != 0) && !($4 == "ran" && $3 == 70) {
        print $2, $3, $4 }' "$T/steps.txt" | sort | uniq -c)
tried=$(awk '$2 != "none"' "$T/steps.txt" | wc -l)
[ "$tried" -gt 100 ] || [ -n "${SKIP_STEPS:-}" ] || die "only $tried steps were tried"
ok
if [ -n "$bad" ]; then
    die "steps whose failure did not stop the run: $(echo "$bad" | tr '\n' ';')"
fi
echo "     $tried setup steps failed in turn: $(awk '$2 != "none" { print $2 }' "$T/steps.txt" | sort | uniq -c | sort -rn | awk '{ printf "%s %s, ", $1, $2 }')"

# --- The receipt matches the code ---
rm -rf ws-tmp nested key-link daemon.py sti.py p3 p4 .claude sub venv socket .env* real-secrets hard-link
git add -A && git commit -qm clean && base=$(git rev-parse HEAD)
allowed 'echo agent >>b.txt'
commit . "agent work"
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo . --base "$base"
first=$(sha256 stanch_receipt.json)
expect 0 "receipt written" "$STANCH" run --count-refusals --chain stanch_receipt.json -- /bin/sh -c 'echo more >>b.txt'
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --chain-root "$first"
commit . "more agent work"
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo . --base "$base"
[ "$FAILED" = 0 ] || { echo "test_linux: $FAILED failed, $PASS passed" >&2; exit 1; }
done_testing
