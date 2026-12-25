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
# The receipts are files that a merge gate accepts in the repository.
base=$(git rev-parse HEAD)
"$STANCH" run -- /bin/sh -c 'echo agent >>b.txt' >"$T/err" 2>&1 || die "run failed beside MCP receipts"
commit . "work, with MCP receipts"
expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo . --base "$base"

# --- Options, and how a server ends ---
printf '{"method":"exit","params":7}\n' | "$STANCH" mcp -- python3 server.py >/dev/null 2>"$T/err"
[ $? = 7 ] || die "the server's exit code was lost"
expect 64 "unknown option" "$STANCH" mcp --policy "$T/none.toml" -- true
expect 64 "unknown option" "$STANCH" mcp --chain x -- true
request 1 | "$STANCH" mcp --net=allow -- python3 server.py >"$T/out" 2>"$T/err" || die "mcp failed with --net=allow"
# When the client goes away, so does the server.
(sleep 1) | "$STANCH" mcp -- python3 server.py >/dev/null 2>"$T/err" ||
    die "the server did not stop at the end of its input"
grep -q "receipt written" "$T/err" || die "no receipt after the client left"
ok
[ "$FAILED" = 0 ] || { echo "test_mcp: $FAILED failed, $PASS passed" >&2; exit 1; }
done_testing
