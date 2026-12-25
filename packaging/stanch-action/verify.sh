#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs "stanch verify" on the pull request's receipt and writes the job summary.
set -euo pipefail
fail() {
    echo "::error::$1" >&2
    printf '### Stanch receipt: not accepted\n\n%s\n' "$1" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
    exit 1
}
bin=${STANCH_BIN:?install.sh has not run}
receipt=${INPUT_RECEIPT:-stanch_receipt.json}
args=(verify "$receipt" --repo .)
ids=0
for id in $(tr ',\n\r\t' '    ' <<<"${INPUT_ALLOWED_KEY_IDS:-}"); do
    [[ $id =~ ^[0-9a-f]{64}$ ]] || fail "allowed-key-ids must hold key IDs of 64 lowercase hexadecimal digits"
    args+=(--allowed-key-id "$id")
    ids=$((ids + 1))
done
[ "$ids" -gt 0 ] || fail "allowed-key-ids is empty. Without a pinned key, a receipt signed by anyone would pass."
[ -f "$receipt" ] || fail "The pull request has no receipt (stanch_receipt.json)."
[ -z "${INPUT_BASE:-}" ] || args+=(--base "$INPUT_BASE")
[ -z "${INPUT_HEAD:-}" ] || args+=(--head "$INPUT_HEAD")
[ -z "${INPUT_CHAIN_ROOT:-}" ] || args+=(--chain-root "$INPUT_CHAIN_ROOT")
code=0
out=$("$bin" "${args[@]}" 2>&1) || code=$?
printf '%s\n' "$out"
# The receipt comes from the pull request, so nothing in it may be read as markup.
escaped=$(printf '%s' "$out" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g')
{
    if [ "$code" = 0 ]; then echo "### Stanch receipt: accepted"; else echo "### Stanch receipt: not accepted"; fi
    printf '\n<pre>\n%s\n</pre>\n' "$escaped"
} >>"${GITHUB_STEP_SUMMARY:-/dev/null}"
exit "$code"
