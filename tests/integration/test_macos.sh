#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Containment on macOS: ordinary work succeeds, and escapes are refused.
# shellcheck disable=SC2016 # single quotes: the shell inside the sandbox expands these
. "$(dirname "$0")/lib.sh"
[ "$(uname -s)" = Darwin ] || { echo "skip $(basename "$0" .sh): not macOS"; exit 0; }

# Macs are scarce in CI, so report every failure instead of stopping at the first.
FAILED=0
die() {
    echo "FAIL [test_macos:${BASH_LINENO[*]: -2:1}] $*" >&2
    [ ! -s "$T/out" ] || head -n 12 "$T/out" | sed 's/^/    /' >&2
    FAILED=$((FAILED + 1))
}
[ -x "$STANCH" ] || { echo "FAIL test_macos: $STANCH is not built" >&2; exit 1; }
set +e

W=$T/w
new_repo "$W"
cd "$W"
run() { "$STANCH" run -- "$@"; }
exec </dev/null # so that nothing can wait for an answer

sh_in() { run /bin/sh -c "$1"; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/stanch_receipt.json" "$1"; }
# allowed <shell command>: must work inside the sandbox
allowed() { expect 0 "receipt written" sh_in "$1"; }
# denied <shell command>: must fail because the system refused it
denied() {
    local code=0
    sh_in "$1" >"$T/out" 2>&1 || code=$?
    [ "$code" != 0 ] || die "worked inside the sandbox: $1"
    grep -qE "receipt written" "$T/out" || die "no receipt: $1"
    grep -qiE "not permitted|denied|refused by|unable to|EPERM" "$T/out" || die "failed for another reason: $1"
    PASS=$((PASS + 1))
}

# --- Ordinary work ---
run true >"$T/out" 2>&1 || { cat "$T/out" >&2; echo "FAIL test_macos: the sandbox does not start" >&2; exit 1; }
allowed 'echo hi >new.txt && cat new.txt && mkdir -p a/b && mv new.txt a/b/ && rm a/b/new.txt'
allowed 'echo x >"$TMPDIR/scratch" && cat "$TMPDIR/scratch"'
allowed 'ls -la . >/dev/null && find . >/dev/null && id >/dev/null && date >/dev/null'
allowed 'echo change >>a.txt && git status --short && git diff >/dev/null && git add -A && git commit -qm inside && git log -1 --format=%an | grep -q Test'
allowed '/usr/bin/perl -e "print 1" && /usr/bin/python3 -c "import subprocess, tempfile; tempfile.mkstemp(); subprocess.run([\"true\"])"'
allowed 'printf "int main(void){return 0;}" >t.c && cc -o t t.c && ./t && rm t t.c'
expect 3 "receipt written" sh_in 'exit 3'
[ "$(field exit_code)" = 3 ] || die "wrong exit code in the receipt"
expect 127 "cannot run" run no-such-command
expect 126 "cannot run" run ./a.txt
expect 143 "receipt written" sh_in 'kill -TERM $$'
[ "$(field refusal_count)" = None ] || die "macOS receipts must not claim an exact count"

# Input and output redirected to files outside the workspace.
echo from-outside >"$T/input"
run /bin/cat <"$T/input" >"$T/output" 2>"$T/out" || die "cat failed with redirected files"
[ "$(cat "$T/output")" = from-outside ] || die "redirected output was lost"
run /usr/bin/python3 -c 'print("printed")' >"$T/output" 2>"$T/out"
[ "$(cat "$T/output")" = printed ] || die "redirected output from Python was lost"
PASS=$((PASS + 2))

# --- Environment ---
SECRET_TOKEN=abc123 expect 0 "receipt written" sh_in '[ -z "${SECRET_TOKEN:-}" ] && [ -n "$HOME" ]'
printf '[environment]\npass = ["SECRET_TOKEN"]\n' >"$T/env.toml"
SECRET_TOKEN=abc123 expect 0 "receipt written" "$STANCH" run --policy "$T/env.toml" -- /bin/sh -c '[ "$SECRET_TOKEN" = abc123 ]'

# --- Protected files ---
echo SECRET=1 >.env
echo SECRET=1 >.env.local
echo SAMPLE=1 >.env.example
mkdir -p sub/dir
echo SECRET=1 >sub/dir/.env
ln -s .env link-to-env
for f in .env .env.local .env.example sub/dir/.env link-to-env .ENV ./sub/../.env; do denied "cat '$f'"; done
denied 'ln .env copy && cat copy'
denied 'cp .env copy'
denied 'cp -c .env copy'
denied 'mv .env copy && cat copy'
denied 'echo x >>.env'
denied 'rm -f .env'
[ "$(cat .env)" = SECRET=1 ] || die ".env was changed"
printf '[filesystem]\nallow_env_templates = [".env.example"]\n' >"$T/tpl.toml"
expect 0 "SAMPLE=1" "$STANCH" run --policy "$T/tpl.toml" -- cat .env.example
expect 1 "not permitted" "$STANCH" run --policy "$T/tpl.toml" -- cat .env.local

# blocked <shell command>: must fail, for programs that do not say why
blocked() {
    local code=0
    sh_in "$1" >"$T/out" 2>&1 || code=$?
    [ "$code" != 0 ] || die "worked inside the sandbox: $1"
    grep -q "receipt written" "$T/out" || die "no receipt: $1"
    PASS=$((PASS + 1))
}

# --- Outside the workspace ---
mkdir -p "$HOME/.ssh" "$HOME/docs"
for d in .aws .gnupg .kube; do
    mkdir "$HOME/$d"
    echo key >"$HOME/$d/secret"
    denied "cat '$HOME/$d/secret'"
done
echo key >"$HOME/.ssh/id"
echo doc >"$HOME/docs/note"
echo out >"$T/outside"
ln -s "$HOME/.ssh/id" key-link
for f in "$HOME/.ssh/id" "$HOME/docs/note" "$T/outside" key-link "/System/Volumes/Data$HOME/docs/note" \
    "/.vol/$(stat -f '%d/%i' "$HOME/docs/note")"; do denied "cat '$f'"; done
denied "ls '$HOME'"
denied "ls '$HOME/.ssh'"
denied "echo x >'$T/created'"
denied "echo x >>'$T/outside'"
denied "ln '$T/outside' inside && cat inside"
denied "mv a.txt '$T/moved'"
denied "rm -r '$HOME/docs'"
if [ -e "$T/created" ] || [ -e "$T/moved" ] || [ ! -e "$HOME/docs/note" ]; then die "something changed outside"; fi
printf '[filesystem]\nread = ["~/docs"]\nwrite = ["%s/extra"]\n' "$T" >"$T/more.toml"
mkdir "$T/extra"
expect 0 "doc" "$STANCH" run --policy "$T/more.toml" -- cat "$HOME/docs/note"
expect 0 "receipt written" "$STANCH" run --policy "$T/more.toml" -- /bin/sh -c "echo x >'$T/extra/f'"
expect 1 "not permitted" "$STANCH" run --policy "$T/more.toml" -- /bin/sh -c "echo x >'$HOME/docs/note'"
# A policy path that is a link to a secret does not unlock it.
ln -s "$HOME/.ssh" "$T/innocent"
printf '[filesystem]\nread = ["%s/innocent"]\n' "$T" >"$T/link.toml"
expect 1 "not permitted" "$STANCH" run --policy "$T/link.toml" -- cat "$HOME/.ssh/id"
# The signing key.
keys="$HOME/Library/Application Support/stanch"
[ -s "$keys/key.p256" ] || die "no key was created"
denied "cat '$keys/key.p256'"

# --- Files that make other tools run programs ---
cfg=$(sha256 .git/config)
new_repo nested && mkdir -p .claude .vscode
denied 'git config core.fsmonitor ./evil'
denied 'echo x >>.git/config'
denied 'echo x >.git/hooks/pre-commit'
denied 'mv .git gone'
denied 'mv .git/hooks gone'
denied 'ln .git/config c && echo x >>c'
denied 'echo x >>nested/.git/config'
denied 'echo x >>.GIT/Config'
denied 'mkdir other && mkdir other/.git'
denied 'git init -q made'
denied 'git clone -q . cloned'
denied 'git remote add x https://example.com/x.git'
denied 'mkdir "$TMPDIR/r" && mkdir "$TMPDIR/r/.git"'
denied 'echo x >.vscode/tasks.json'
denied 'echo x >.claude/settings.json'
denied 'mv .claude gone'
denied 'echo x >.mcp.json'
denied 'mkdir .stanch/receipts/x'
denied 'echo {} >stanch_receipt.json'
[ "$cfg" = "$(sha256 .git/config)" ] || die ".git/config was changed"
# Spellings that macOS treats as the same name.
denied 'printf x >"stanch.toml"'
denied "printf x >\$(printf '\\357\\254\\206anch.toml')"
mv .vscode away
denied "mkdir \$(printf '.v\\305\\277code')"
denied "mkdir \$(printf '.v\\305\\277code') && mkdir \$(printf '.v\\305\\277code')/x"
mv away .vscode
denied "echo x >\$(printf '.git/hoo\\342\\204\\252s/pre-commit')"
denied "echo x >\$(printf 'nested/.git/con\\357\\254\\201g')"
denied "mkdir n2 \$(printf 'n2/.git')"
allowed 'mkdir café straße && echo x >"café/naïve ſ K" && rm -r café straße'
allowed 'echo x >.claude/notes.md'

# --- Network ---
python3 -c '
import socket, sys
s = socket.create_server(("127.0.0.1", 0)); print(s.getsockname()[1], flush=True)
while True: s.accept()[0].sendall(b"hello\n")' >"$T/port" &
server=$!
disown # no "Terminated" message when it is stopped
trap 'kill $server 2>/dev/null; chmod -R u+rwX "$T"; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
port=$(cat "$T/port")
connect="/usr/bin/python3 -c 'import socket; print(socket.create_connection((\"127.0.0.1\", $port), 5).recv(9))'"
denied "$connect"
denied "/usr/bin/python3 -c 'import socket; socket.create_server((\"127.0.0.1\", 0))'"
expect 0 "hello" "$STANCH" run --net=allow -- /bin/sh -c "$connect"
[ "$(field network_mode)" = allow ] || die "wrong network mode"
denied 'python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b\"x\", (\"8.8.8.8\", 53))"'
expect 71 "stanch: refused:" "$STANCH" run --net-allow=example.com -- true
expect 71 "stanch: refused:" "$STANCH" mcp -- true

# --- Acting through other programs ---
blocked "launchctl submit -l stanch.test -- /usr/bin/touch '$T/launched'"
blocked "osascript -e 'tell application \"Finder\" to activate'"
denied "open -a Calculator"
# Lists the names of system entries, never their contents.
chain="security dump-keychain /Library/Keychains/System.keychain"
$chain >"$T/outside-list" 2>/dev/null
grep -q class: "$T/outside-list" || echo "note: the system keychain is empty, so its check proves nothing"
sh_in "$chain" >"$T/out" 2>&1
! grep -q class: "$T/out" || die "the keychain could be read"
denied "ps aux"
sleep 60 &
victim=$!
disown
denied "kill -9 $victim"
kill -0 "$victim" || die "a process outside was killed"
kill "$victim"
[ ! -e "$T/launched" ] || die "launchd ran a program outside the sandbox"

# --- Nothing survives the run ---
allowed '(sleep 300 & echo $! >p1); nohup sleep 301 >/dev/null 2>&1 & echo $! >p2; true'
cat >daemon.py <<'PY'
import os, signal, sys, time
if os.fork(): os.waitpid(-1, 0); sys.exit()
os.setsid()
if os.fork(): os._exit(0)
signal.signal(signal.SIGTERM, signal.SIG_IGN); signal.signal(signal.SIGHUP, signal.SIG_IGN)
open("p3", "w").write(str(os.getpid()))
time.sleep(300)
PY
allowed '/usr/bin/python3 daemon.py; for i in $(seq 100); do [ -s p3 ] && exit 0; sleep 0.1; done; exit 1'
for f in p1 p2 p3; do ! kill -0 "$(cat $f)" 2>/dev/null || die "process $f outlived the run"; done
for sig in INT TERM HUP; do
    rm -f p4
    # A shell starts background jobs with SIGINT ignored, so go through Python.
    python3 -c '
import signal, subprocess, sys, time, os
signal.signal(signal.SIGINT, signal.default_int_handler)
p = subprocess.Popen(sys.argv[2:])
end = time.time() + 30
while not (os.path.exists("p4") and os.path.getsize("p4")):
    if p.poll() is not None or time.time() > end: p.kill(); sys.exit("the command did not start")
    time.sleep(0.05)
p.send_signal(getattr(signal, "SIG" + sys.argv[1]))
sys.exit(p.wait(60))' "$sig" "$STANCH" run -- /bin/sh -c 'sleep 300 & echo $! >p4; wait' >"$T/out" 2>&1 && die "SIG$sig was ignored"
    grep -q "receipt written" "$T/out" || die "no receipt after SIG$sig"
    ! kill -0 "$(cat p4)" 2>/dev/null || die "a process outlived SIG$sig"
    PASS=$((PASS + 1))
done
[ -z "$(ls -A "$TMPDIR")" ] || die "temporary files were left behind: $(ls -A "$TMPDIR")"

# --- Terminal ---
cat >"$T/terminal.py" <<'PY'
import os, pty, sys
# Runs a command on a new terminal; prints everything that appears on it.
def read(fd):
    try: return os.read(fd, 1024)
    except OSError: return b""
sys.exit(os.waitstatus_to_exitcode(pty.spawn(sys.argv[1:], read)) if sys.version_info >= (3, 9) else pty.spawn(sys.argv[1:], read) >> 8)
PY
cat >sti.py <<'PY'
import fcntl, sys, termios
fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0" * 8)
try: fcntl.ioctl(0, termios.TIOCSTI, b"x")
except OSError as e: print("typing refused", e); sys.exit(0)
print("TYPED INTO THE TERMINAL"); sys.exit(9)
PY
expect 0 "typing refused" python3 "$T/terminal.py" "$STANCH" run -- /usr/bin/python3 sti.py
expect 0 "is a terminal" python3 "$T/terminal.py" "$STANCH" run -- /bin/sh -c '[ -t 0 ] && stty -a >/dev/null && echo is a terminal'

# --- Fail closed ---
expect 71 "refused" /usr/bin/sandbox-exec -p '(version 1)(allow default)' "$STANCH" run -- touch nested-ran
[ ! -e nested-ran ] || die "ran inside another sandbox"
# TMPDIR inside the workspace would put the private directory within reach.
mkdir ws-tmp
TMPDIR=$W/ws-tmp expect 71 "not blocked" "$STANCH" run -- touch tmp-ran
[ ! -e tmp-ran ] || die "ran although a check failed"
expect 71 "not blocked" "$STANCH" __enter 1 1 "$T" x 1 /usr/bin/touch entered
[ ! -e entered ] || die "the last step ran without a sandbox"

# --- The receipt matches the code ---
rm -rf ws-tmp nested link-to-env key-link p1 p2 p3 p4 daemon.py sti.py .claude .vscode sub .env*
git add -A && git commit -qm clean && base=$(git rev-parse HEAD)
allowed 'echo agent >>b.txt'
commit . "agent work"
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo . --base "$base"
first=$(sha256 stanch_receipt.json)
expect 0 "receipt written" "$STANCH" run --chain stanch_receipt.json -- /bin/sh -c 'echo more >>b.txt'
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --chain-root "$first"
commit . "more agent work"
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo . --base "$base"
[ "$FAILED" = 0 ] || { echo "test_macos: $FAILED failed, $PASS passed" >&2; exit 1; }
done_testing
