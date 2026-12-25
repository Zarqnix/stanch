#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Downloads the pinned release of Stanch and checks its SHA-256 before anything of
# it is unpacked or run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=$(awk '$1 == "version" { print $2 }' "$here/release.txt")
[ "$version" != none ] || { echo "::error::this version of the action pins no Stanch release yet" >&2; exit 1; }
case "$(uname -s)-$(uname -m)" in
Linux-x86_64) platform=linux-x86_64 ;;
Linux-aarch64) platform=linux-arm64 ;;
Darwin-arm64) platform=macos-arm64 ;;
Darwin-x86_64) platform=macos-x86_64 ;;
*) echo "::error::Stanch has no release for $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac
asset=stanch-$version-$platform.tar.gz
want=$(awk -v a="$asset" '$2 == a { print $1 }' "$here/release.txt")
[ "${#want}" = 64 ] || { echo "::error::no SHA-256 is pinned for $asset" >&2; exit 1; }
# STANCH_RELEASE_URL exists for this action's own tests.
url=${STANCH_RELEASE_URL:-https://github.com/Zarqnix/stanch/releases/download/v$version}/$asset
dir=$(mktemp -d "${RUNNER_TEMP:-/tmp}/stanch.XXXXXX")
curl -fsSL --retry 3 -o "$dir/$asset" "$url"
if command -v sha256sum >/dev/null; then got=$(sha256sum "$dir/$asset"); else got=$(shasum -a 256 "$dir/$asset"); fi
got=${got%% *}
if [ "$got" != "$want" ]; then
    rm -f "${dir:?}/${asset:?}"
    echo "::error::$asset has SHA-256 $got, but $want is pinned. Nothing was run." >&2
    exit 1
fi
tar -xzf "$dir/$asset" -C "$dir"
echo "STANCH_BIN=$dir/stanch-$version-$platform/stanch" >>"$GITHUB_ENV"
