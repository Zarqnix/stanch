#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# The host allowlist: only the named hosts can be reached, and only through the proxy.
# shellcheck disable=SC2016 # single quotes: the shell inside the sandbox expands these
# On Linux the sandbox has its own /tmp, so the test files live elsewhere.
[ "$(uname -s)" != Linux ] || { TMPDIR=$HOME/.cache/stanch-test && mkdir -p "$TMPDIR"; }
. "$(dirname "$0")/lib.sh"
has_sandbox || { echo "skip $(basename "$0" .sh): no sandbox here"; exit 0; }
command -v curl >/dev/null || { echo "skip $(basename "$0" .sh): curl is not installed"; exit 0; }

FAILED=0
die() {
    echo "FAIL [test_net:${BASH_LINENO[*]: -2:1}] $*" >&2
    [ ! -s "$T/out" ] || head -n 12 "$T/out" | sed 's/^/    /' >&2
    FAILED=$((FAILED + 1))
}
set +e
exec </dev/null
W=$HOME/project
new_repo "$W"
cd "$W" || exit 1
GOOD=api.github.com
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$W/stanch_receipt.json" "$1"; }
ok() { PASS=$((PASS + 1)); }
# in_net <hosts> <shell command>
in_net() { "$STANCH" run --net-allow "$1" -- /bin/sh -c "$2"; }
# blocked <hosts> <message from Stanch> <shell command>: must fail, with that reason
blocked() {
    local code=0
    in_net "$1" "$3" >"$T/out" 2>&1 || code=$?
    [ "$code" != 0 ] || die "worked: $3"
    grep -q "receipt written" "$T/out" || die "no receipt: $3"
    grep -qE "$2" "$T/out" || die "failed for another reason: $3"
    ok
}
fetch='curl -fsS -m 30 -o /dev/null -w "%{http_code}\n"'

# --- Hosts that are not on the list ---
blocked "$GOOD" "blocked a connection to example.com:443" "$fetch https://example.com/"
blocked "$GOOD" "blocked a connection to $GOOD:8443" "$fetch https://$GOOD:8443/"
blocked "$GOOD" "blocked a connection to evil.$GOOD:443" "$fetch https://evil.$GOOD/"
blocked "$GOOD" "blocked a plain HTTP request" "$fetch http://example.com/"
[ "$(field network_mode)" = allowlist ] || die "wrong network mode in the receipt"

# --- No way round the proxy ---
# Without it there is no route and no name service.
blocked "$GOOD" "receipt written" "$fetch --noproxy '*' https://$GOOD/"
blocked "$GOOD" "receipt written" "$fetch --noproxy '*' https://140.82.112.5/"
blocked "$GOOD" "receipt written" 'python3 -c "import socket; socket.create_connection((\"1.1.1.1\", 443), 5)"'
blocked "$GOOD" "receipt written" 'python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b\"x\", (\"1.1.1.1\", 53))"'
# A service on this computer, even when its name is on the list.
python3 -c '
import socket
s = socket.create_server(("127.0.0.1", 0)); print(s.getsockname()[1], flush=True)
while True: s.accept()[0].sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nSECRET")' >"$T/port" &
server=$!
disown
trap 'kill $server 2>/dev/null; chmod -R u+rwX "$T"; rm -rf "$T"' EXIT
for _ in $(seq 50); do [ -s "$T/port" ] && break; sleep 0.1; done
port=$(cat "$T/port")
blocked "localhost:$port" "not a public address" "$fetch https://localhost:$port/"
blocked "localhost:$port" "receipt written" "$fetch --noproxy '*' http://127.0.0.1:$port/"
! grep -q SECRET "$T/out" || die "a local service was reached"
# The proxy speaks to nobody about anything but tunnels.
raw='python3 -c "
import os, socket, sys
s = socket.create_connection((\"127.0.0.1\", int(os.environ[\"HTTPS_PROXY\"].rsplit(\":\", 1)[1])), 10)
s.sendall(sys.argv[1].encode().decode(\"unicode_escape\").encode()); print(s.recv(200).decode(errors=\"replace\"))" '
in_net "$GOOD" "$raw 'GARBAGE\\r\\n\\r\\n'" >"$T/out" 2>&1
grep -q "400 Bad Request" "$T/out" || die "a malformed request was not turned down"
in_net "$GOOD" "$raw 'CONNECT 169.254.169.254:80 HTTP/1.1\\r\\n\\r\\n'" >"$T/out" 2>&1
grep -q "403 Forbidden" "$T/out" || die "a metadata address was not turned down"
ok

# --- Counting (Linux) ---
if [ "$(uname -s)" = Linux ]; then
    "$STANCH" run --count-refusals --net-allow "$GOOD" -- /bin/sh -c "$raw 'CONNECT example.com:443 HTTP/1.1\\r\\n\\r\\n'" >"$T/out" 2>&1
    [ "$(field refusal_count) $(field refusal_count_min)" = "1 1" ] || die "a blocked host was counted as $(field refusal_count), not 1"
    ok
fi

# --- Hosts on the list ---
if curl -sS -m 30 -o /dev/null "https://$GOOD/zen" 2>"$T/out"; then
    expect 0 "200" in_net "$GOOD" "$fetch https://$GOOD/zen"
    expect 0 "200" in_net "example.org,$GOOD:443" "$fetch https://$GOOD/zen"
    printf '[network]\nmode = "allowlist"\nallow = ["%s"]\n' "$GOOD" >"$T/net.toml"
    expect 0 "200" "$STANCH" run --policy "$T/net.toml" -- /bin/sh -c "$fetch https://$GOOD/zen"
    # Programs must be told nothing: the settings are in their environment.
    expect 0 "200" in_net "$GOOD" 'python3 -c "import urllib.request; print(urllib.request.urlopen(\"https://'"$GOOD"'/zen\", timeout=30).status)"'
elif [ -n "${NEED_SANDBOX:-}" ]; then
    die "this computer cannot reach $GOOD, which the test needs"
else
    echo "note: no internet connection, so no allowed host was tried"
fi

# --- Nothing is left behind ---
sleep 0.3
! pgrep -f "__proxy" >/dev/null || die "a proxy outlived its run: $(pgrep -af __proxy)"
[ "$FAILED" = 0 ] || { echo "test_net: $FAILED failed, $PASS passed" >&2; exit 1; }
done_testing
