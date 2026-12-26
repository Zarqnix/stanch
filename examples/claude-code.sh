#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Starts Claude Code inside Stanch, in the repository that you are in.
#
#   claude-code.sh [options for claude...]
#
# It can change this repository and reach Anthropic, and nothing else. For more hosts,
# separated by commas:  ALLOW_HOSTS=registry.npmjs.org claude-code.sh
#
# Claude Code gets a folder of its own, ~/.stanch-claude/state, instead of your
# ~/.claude. Do not use that folder outside Stanch.
#
# Your normal login is out of reach inside, so Claude Code needs a token from
# "claude setup-token" or an API key. Set CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY,
# or paste it when asked. This script does not save it.
set -eu

die() { echo "claude-code: $*" >&2; exit 2; }
# This script runs outside the sandbox. A folder of the project can be on PATH, and an
# earlier session could have left a program there. So only Claude Code itself, which
# runs inside, is looked up there. Everything else comes from the system's folders.
claude=$(command -v "${CLAUDE:-claude}") || die "Claude Code is not installed"
your_path=$PATH
PATH=/usr/bin:/bin:/usr/sbin:/sbin
stanch=${STANCH:-}
for file in /usr/local/bin/stanch /opt/homebrew/bin/stanch /usr/bin/stanch; do
    [ -n "$stanch" ] || [ ! -x "$file" ] || stanch=$file
done
[ -n "$stanch" ] || die "Stanch is not installed"

if [ -z "${ANTHROPIC_API_KEY:-}" ] && [ -z "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]; then
    [ -t 0 ] || die "set CLAUDE_CODE_OAUTH_TOKEN or ANTHROPIC_API_KEY"
    printf 'Paste your token or API key, then press Enter twice (it is not shown): '
    trap 'stty echo; exit 130' INT TERM
    stty -echo
    secret=
    while IFS= read -r line; do
        line=$(printf %s "$line" | tr -d '[:space:]')
        [ -n "$line" ] || [ -z "$secret" ] || break
        secret=$secret$line
    done
    stty echo; echo
    trap - INT TERM
    case $secret in
        '') die "nothing was entered" ;;
        sk-ant-oat*) CLAUDE_CODE_OAUTH_TOKEN=$secret; export CLAUDE_CODE_OAUTH_TOKEN ;;
        *) ANTHROPIC_API_KEY=$secret; export ANTHROPIC_API_KEY ;;
    esac
    unset secret line
fi

# The policy is outside the folder that Claude Code can write to, or it could change it.
base=$HOME/.stanch-claude
state=$base/state
(umask 077 && mkdir -p "$state/tmp")
[ -e "$state/.claude.json" ] || echo '{"hasCompletedOnboarding":true}' >"$state/.claude.json"
program=$(readlink -f "$claude")
case $program in
    */node_modules/*) program_dir=${program%%/node_modules/*}/node_modules ;;
    *) program_dir=$(dirname "$program") ;;
esac
hosts=$(printf %s "api.anthropic.com,${ALLOW_HOSTS:-}" | tr -d ' "' | sed 's/,*$//; s/,,*/", "/g')
cat >"$base/policy.toml" <<END
[filesystem]
read  = ["$program_dir"]
write = ["$state"]

[network]
mode  = "allowlist"
allow = ["$hosts"]

[environment]
pass = [
    "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN",
    "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_TMPDIR",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "DISABLE_AUTOUPDATER", "DISABLE_INSTALLATION_CHECKS",
]
END
CLAUDE_CONFIG_DIR=$state
CLAUDE_CODE_TMPDIR=$state/tmp
CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
DISABLE_AUTOUPDATER=1
DISABLE_INSTALLATION_CHECKS=1
export CLAUDE_CONFIG_DIR CLAUDE_CODE_TMPDIR CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC \
    DISABLE_AUTOUPDATER DISABLE_INSTALLATION_CHECKS

# Stanch's messages would appear in the middle of Claude Code's screen, so they wait
# in a file until it has ended.
code=0
PATH=$your_path "$stanch" run --policy "$base/policy.toml" -- "$program" "$@" \
    2>"$base/messages" || code=$?
sort -u "$base/messages" | grep '^stanch: blocked' >&2 || true
grep -v '^stanch: blocked' "$base/messages" >&2 || true
exit "$code"
