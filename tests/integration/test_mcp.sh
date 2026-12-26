#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# stanch mcp: a server on standard input and output, with a read-only workspace.
[ "$(uname -s)" != Linux ] || { TMPDIR=$HOME/.cache/stanch-test && mkdir -p "$TMPDIR"; }
. "$(dirname "$0")/lib.sh"
has_sandbox || { echo "skip $(basename "$0" .sh): no sandbox here"; exit 0; }

FAILED=0
die() {
    echo "FAIL [test_mcp:${BASH_LINENO[*]: -2:1}] $*" >&2
    [ ! -s "$T/err" ] || head -n 12 "$T/err" | sed 's/^/    /' >&2
    FAILED=$((FAILED + 1))
}
set +e
W=$HOME/project
new_repo "$W"
cd "$W" || exit 1
ok() { PASS=$((PASS + 1)); }
# A stand-in for a server: answers each request line with one line of JSON.
cat >server.py <<'PY'
import json, os, sys, tempfile
def attempt(action):
    try: action(); return "ok"
    except OSError as e: return e.strerror
for line in sys.stdin:
    request = json.loads(line)
    if request.get("method") == "exit": sys.exit(int(request["params"]))
    result = {
        "write_workspace": attempt(lambda: open("made-by-server", "w")),
        "write_tmp": attempt(lambda: tempfile.mkstemp()),
        "read_workspace": attempt(lambda: open("a.txt").read()),
        "read_env": attempt(lambda: open(".env").read()),
        "token": os.environ.get("SECRET_TOKEN", ""),
    }
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
PY
echo SECRET=1 >.env
commit . "server"
request() { printf '{"jsonrpc":"2.0","id":%s,"method":"tools/call"}\n' "$1"; }
answer() { python3 -c 'import json,sys; print(json.loads(open(sys.argv[1]).readlines()[int(sys.argv[2])])["result"][sys.argv[3]])' "$T/out" "$1" "$2"; }

# --- The protocol is not disturbed ---
{ request 1; request 2; } | SECRET_TOKEN=abc "$STANCH" mcp -- python3 server.py >"$T/out" 2>"$T/err" ||
    die "the server did not end normally"
[ "$(wc -l <"$T/out" | tr -d ' ')" = 2 ] || die "standard output is not exactly the server's two answers"
! grep -q stanch "$T/out" || die "Stanch wrote to standard output"
python3 -c 'import json,sys; [json.loads(l) for l in open(sys.argv[1])]' "$T/out" || die "standard output is not JSON lines"
grep -q "stanch: workspace" "$T/err" || die "Stanch's messages did not go to standard error"
ok

# --- What the server can do ---
[ "$(answer 0 read_workspace)" = ok ] || die "the workspace cannot be read"
[ "$(answer 0 write_tmp)" = ok ] || die "temporary files cannot be written"
[ "$(answer 0 write_workspace)" != ok ] || die "the workspace can be written"
[ ! -e made-by-server ] || die "the server changed the workspace"
[ "$(answer 0 read_env)" != ok ] || die ".env can be read"
[ -z "$(answer 0 token)" ] || die "the caller's environment reached the server"
ok

# --- Receipts ---
name=$(sed -n 's/^stanch: receipt written to //p' "$T/err")
case $name in "$W"/.stanch/mcp/*.json) ;; *) die "no receipt in .stanch/mcp: $name" ;; esac
[ ! -e stanch_receipt.json ] || die "a server replaced the agent's receipt"
expect 0 "VALID" "$STANCH" verify "$name"
"$STANCH" verify "$name" >"$T/out2"
grep -q "server.py" "$T/out2" || die "the receipt does not name the command"
# It names the commit, but makes no claim about the code: a server cannot change it.
python3 -c 'import json,sys; d = json.load(open(sys.argv[1])); sys.exit(not (d["git_head_sha"] and d["git_diff_sha256"] is None))' "$name" ||
    die "an MCP receipt claims to cover the code"
# Several servers at once, each with its own receipt.
for i in 1 2 3; do request "$i" | "$STANCH" mcp -- python3 server.py >/dev/null 2>"$T/err$i" & done
wait
[ "$(find .stanch/mcp -name '*.json' | wc -l | tr -d ' ')" = 4 ] || die "expected four receipts: $(ls .stanch/mcp; cat "$T"/err[123])"
for f in .stanch/mcp/*.json; do "$STANCH" verify "$f" >/dev/null || die "invalid receipt $f"; done
ok

# --- Clients that do not wait [R41] ---
# Claude Code kills its servers about half a second after it has finished.
for way in claude insist kill group gone claude insist kill claude; do
    marker=impatient-$way-$RANDOM$RANDOM
    if name=$(python3 "$ROOT/tests/integration/impatient.py" "$way" "$STANCH" --count-refusals -- python3 server.py "$marker" 2>"$T/err"); then
        "$STANCH" verify "$name" >/dev/null || die "invalid receipt after \"$way\""
        grep -q "$marker" "$name" || die "the receipt after \"$way\" is for another command"
        ok
    else
        die "ending the client with \"$way\""
    fi
done
# The receipts are files that a merge gate accepts in the repository.
base=$(git rev-parse HEAD)
"$STANCH" run -- /bin/sh -c 'echo agent >>b.txt' >"$T/err" 2>&1 || die "run failed beside MCP receipts"
commit . "work, with MCP receipts"
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo . --base "$base"

# --- Options, and how a server ends ---
printf '{"method":"exit","params":7}\n' | "$STANCH" mcp -- python3 server.py >/dev/null 2>"$T/err"
[ $? = 7 ] || die "the server's exit code was lost"
# A policy can name environment variables and more to read, and nothing else [R17].
mkdir -p "$HOME/docs" "$HOME/.ssh"
echo doc >"$HOME/docs/note"
echo key >"$HOME/.ssh/id"
printf '[environment]\npass = ["SECRET_TOKEN"]\n[filesystem]\nread = ["~/docs"]\n' >"$T/server.toml"
cat >reader.py <<'PY'
import json, os, sys
def attempt(action):
    try: return action()
    except OSError as e: return e.strerror
home = os.environ["HOME"]
print(json.dumps({
    "token": os.environ.get("SECRET_TOKEN", ""),
    "read_extra": attempt(lambda: open(home + "/docs/note").read().strip()),
    "write_extra": attempt(lambda: open(home + "/docs/new", "w") and "ok"),
    "write_workspace": attempt(lambda: open("made-by-server", "w") and "ok"),
    "read_env": attempt(lambda: open(".env").read() and "ok"),
    "read_ssh": attempt(lambda: open(home + "/.ssh/id").read() and "ok"),
}))
PY
SECRET_TOKEN=abc "$STANCH" mcp --policy "$T/server.toml" -- python3 reader.py </dev/null >"$T/out" 2>"$T/err" ||
    die "a server with a policy did not run"
got() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$T/out" "$1"; }
[ "$(got token)" = abc ] || die "a named environment variable did not reach the server"
[ "$(got read_extra)" = doc ] || die "an extra path cannot be read"
[ "$(got write_extra)" != ok ] || die "an extra path can be written"
[ "$(got write_workspace)" != ok ] || die "the workspace can be written under a policy"
[ "$(got read_env)" != ok ] || die ".env can be read under a policy"
[ "$(got read_ssh)" != ok ] || die "the SSH folder can be read under a policy"
if [ -e "$HOME/docs/new" ] || [ -e made-by-server ]; then die "the server changed files"; fi
ok
printf '[filesystem]\nwrite = ["~/docs"]\n' >"$T/write.toml"
expect 64 "cannot make paths writable" "$STANCH" mcp --policy "$T/write.toml" -- true
printf '[filesystem]\nread = ["~/.ssh"]\n' >"$T/ssh.toml"
expect 64 "would expose" "$STANCH" mcp --policy "$T/ssh.toml" -- true
expect 64 "unknown option" "$STANCH" mcp --chain x -- true
request 1 | "$STANCH" mcp --net=allow -- python3 server.py >"$T/out" 2>"$T/err" || die "mcp failed with --net=allow"
# When the client goes away, so does the server.
(sleep 1) | "$STANCH" mcp -- python3 server.py >/dev/null 2>"$T/err" ||
    die "the server did not stop at the end of its input"
grep -q "receipt written" "$T/err" || die "no receipt after the client left"
ok
[ "$FAILED" = 0 ] || { echo "test_mcp: $FAILED failed, $PASS passed" >&2; exit 1; }
done_testing
