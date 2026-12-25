#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
. "$(dirname "$0")/lib.sh"

expect 0 "stanch " "$STANCH" --version
expect 0 "usage:" "$STANCH" --help
expect 64 "no subcommand" "$STANCH"
expect 64 "unknown option" "$STANCH" run --bogus -- true

# Where there is no sandbox, or not for this option, nothing may ever run.
refused=("run --net-allow=a.example" "mcp")
if ! has_sandbox; then
    expect 71 "refused" "$STANCH" selfcheck
    refused+=("run" "run --net=none" "run --net=allow")
fi
new_repo "$T/w"
cd "$T/w"
for cmd in "${refused[@]}"; do
    # shellcheck disable=SC2086
    expect 71 "stanch: refused:" "$STANCH" $cmd -- touch "$T/ran"
    [ ! -e "$T/ran" ] || die "the command was run"
done
[ ! -e stanch_receipt.json ] || die "a refused run wrote a receipt"
[ "${#refused[@]}" = 2 ] || [ ! -e "$HOME/.config/stanch" ] || die "a refused run created a key"

# Problems with the request are reported before the containment check.
printf '[network]\nmode = "open"\n' >"$T/bad.toml"
expect 64 "unknown network mode" "$STANCH" run --policy "$T/bad.toml" -- true
expect 64 "cannot open" "$STANCH" run --policy "$T/missing.toml" -- true
expect 64 "valid host name" "$STANCH" run --net-allow '*.example' -- true
echo '{}' >"$T/junk.json"
expect 64 "--chain receipt is invalid" "$STANCH" run --chain "$T/junk.json" -- true
cd "$HOME"
expect 64 "too broad" "$STANCH" run -- true
cd /
expect 64 "too broad" "$STANCH" run -- true
cd "$T/w"
expect 64 "HOME must name" env HOME=/nonexistent "$STANCH" run -- true

expect 2 "cannot open" "$STANCH" verify "$T/none.json"
expect 2 "not a regular file" "$STANCH" verify "$T"
expect 1 "INVALID" "$STANCH" verify "$T/junk.json"
head -c 1100000 /dev/zero >"$T/big"
expect 1 "larger than" "$STANCH" verify "$T/big"
done_testing
