#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
. "$(dirname "$0")/lib.sh"
R=stanch_receipt.json

new_repo "$T/w"
W=$T/w
cd "$W"
BASE=$(git rev-parse HEAD)
echo 1 >>a.txt
h1=$(receipt .)
echo 2 >>a.txt
h2=$(receipt . --chain $R) # second run, nothing committed in between
commit . "after run 2"
echo 3 >>a.txt
h3=$(receipt . --chain $R)
commit . "after run 3"
KEY=$(key_id $R)

[ "$(sha256 $R)" = "$h3" ] || die "wrong receipt hash"
expect 0 "present but not checked" "$STANCH" verify $R
expect 0 "(3 receipts)" "$STANCH" verify $R --chain-root "$h1"
expect 0 "(2 receipts)" "$STANCH" verify $R --chain-root "$h2" --allowed-key-id "$KEY"
expect 0 "(1 receipt)" "$STANCH" verify $R --chain-root "$h3"
expect 1 "ends before reaching" "$STANCH" verify $R --chain-root "$BASE$(printf '0%.0s' {1..24})"
expect 0 "covered (2 receipts)" "$STANCH" verify $R --repo . --base "$BASE" --chain-root "$h1"
# The receipt may be checked from another place, with the archive in the repository.
cp $R "$T/copy.json"
expect 0 "covered (2 receipts)" "$STANCH" verify "$T/copy.json" --repo . --base "$BASE"
# --chain accepts a valid receipt: the run gets past that check, to the next one.
(cd "$HOME" && expect 64 "too broad" "$STANCH" run --chain "$OLDPWD/$R" -- true)

# A commit made between runs, without a receipt, is found.
git clone -q "$W" "$T/gap"
cd "$T/gap"
echo sneaky >>b.txt
commit . "no receipt"
echo 4 >>a.txt
receipt . --chain $R >/dev/null
commit . "after run 4"
expect 0 "use --base" "$STANCH" verify $R --repo .
expect 1 "do not match the earlier receipt" "$STANCH" verify $R --repo . --base "$BASE"
receipt . >/dev/null
commit . "unchained"
expect 1 "not covered by any receipt" "$STANCH" verify $R --repo . --base "$BASE"

# Broken archives.
cd "$W"
sed -i.bak 's/agent/Agent/' ".stanch/receipts/$h2.json"
expect 1 "has been altered" "$STANCH" verify $R --chain-root "$h1"
rm ".stanch/receipts/$h2.json"
expect 1 "was not found" "$STANCH" verify $R --chain-root "$h1"

# With pinned keys, every link must use one of them.
new_repo "$T/k"
cd "$T/k"
"$BUILD/mkreceipt" --key-dir "$T/key2" --workspace . -- other >/dev/null
root=$(sha256 $R)
KEY2=$(key_id $R)
receipt . --chain $R >/dev/null
expect 1 "key that is not allowed" "$STANCH" verify $R --chain-root "$root" --allowed-key-id "$KEY"
expect 0 "(2 receipts)" "$STANCH" verify $R --chain-root "$root" --allowed-key-id "$KEY" --allowed-key-id "$KEY2"
done_testing
