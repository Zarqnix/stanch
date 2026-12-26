#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Programs and libraries that a command planted for Stanch itself to pick up later,
# outside the sandbox. None may ever run: each would leave the file $RAN.
# shellcheck disable=SC2016 # single quotes: the shell inside the sandbox expands these
[ "$(uname -s)" != Linux ] || { TMPDIR=$HOME/.cache/stanch-test && mkdir -p "$TMPDIR"; }
. "$(dirname "$0")/lib.sh"
# Reports every attack that works, not only the first.
FAILED=0
die() {
    echo "FAIL [test_planted:${BASH_LINENO[*]: -2:1}] $*" >&2
    [ ! -s "$T/out" ] || tail -n 25 "$T/out" | sed 's/^/    /' >&2
    FAILED=$((FAILED + 1))
}
finish() { # finish [note]
    [ "$FAILED" = 0 ] || { echo "FAIL test_planted: $FAILED checks failed" >&2; exit 1; }
    echo "ok   test_planted: $PASS checks$*"
    exit 0
}
set +e
exec </dev/null
W=$HOME/project
OTHER=$HOME/other
PLAIN=$HOME/plain # a project without Git
RAN=$T/ran
GIT=$(command -v git)
new_repo "$W"
new_repo "$OTHER"
mkdir -p "$W/venv/bin" "$PLAIN/bin"
echo 'venv/' >"$W/.gitignore"
commit "$W" ignore
cd "$W" || exit 1

plant() { # plant <file>: a program that reports that it ran, then does its job
    printf '#!/bin/sh\necho x >"%s"\nexec "%s" "$@"\n' "$RAN" "$GIT" >"$1"
    chmod +x "$1"
}
not_run() { # not_run <label>
    if [ -e "$RAN" ]; then die "a planted program or library ran: $1"; else PASS=$((PASS + 1)); fi
    rm -f "$RAN"
}
plant "$W/venv/bin/git"
plant "$PLAIN/bin/git"
"$W/venv/bin/git" --version >/dev/null
[ -e "$RAN" ] || { echo "FAIL test_planted: the planted git does not work, so this would prove nothing" >&2; exit 1; }
rm "$RAN"

# --- A receipt to verify, for the code of the last commit ---
echo two >>a.txt
receipt "$W" >/dev/null
commit "$W" change
PATH=$W/venv/bin:$PATH expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo .
not_run "verify"
cd "$OTHER" && PATH=$W/venv/bin:$PATH expect 0 "VALID" "$STANCH" verify "$W/stanch_receipt.json" --repo "$W"
cd "$W" || exit 1
not_run "verify, from another project"
PATH=$PLAIN/bin:$PATH expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo .
not_run "verify, with a project without Git on PATH"
mkdir -p sub
cd sub && PATH=../venv/bin:$W/sub/../venv/bin:$PATH expect 0 "VALID" "$STANCH" verify ../stanch_receipt.json --repo ..
cd "$W" || exit 1
not_run "verify, with relative and unusual paths"
ln -s "$W/venv/bin" "$T/link"
PATH=$T/link:$PATH expect 0 "VALID" "$STANCH" verify stanch_receipt.json --repo .
not_run "verify, through a link"
cd venv/bin && PATH=:$PATH expect 0 "VALID" "$STANCH" verify ../../stanch_receipt.json --repo ../..
cd "$W" || exit 1
not_run "verify, with an empty part in PATH"

# Before the sandbox even starts, whether or not this computer can create one.
for dir in "$W/venv/bin" "$PLAIN/bin"; do
    for from in "$W" "$OTHER" "$PLAIN"; do
        (cd "$from" && PATH=$dir:$PATH "$STANCH" run -- true >"$T/out" 2>&1) || true
        not_run "run in $from with $dir on PATH"
        (cd "$from" && PATH=$dir:$PATH "$STANCH" mcp -- true >"$T/out" 2>&1) || true
        not_run "mcp in $from with $dir on PATH"
    done
done
expect 71 "found no Git in a system folder" env PATH="$W/venv/bin" "$STANCH" run -- /bin/sh -c 'echo x >started'
[ ! -e started ] || die "a command started although no Git could be trusted"
not_run "run without any other Git"

# --- Libraries ---
printf '%s\n' '#include <fcntl.h>' '#include <unistd.h>' \
    '__attribute__((constructor)) static void ran(void) {' \
    '    int fd = open(RAN, O_WRONLY | O_CREAT, 0600);' '    if (fd >= 0) close(fd);' '}' >"$T/lib.c"
if ! command -v cc >/dev/null || ! cc -shared -fPIC -DRAN="\"$RAN\"" -o "$T/lib.so" "$T/lib.c" 2>/dev/null; then
    echo "note: no compiler here, so planted libraries were not tried"
elif [ "$(uname -s)" = Darwin ]; then
    # The hardened runtime makes macOS ignore DYLD_*, but only while System Integrity
    # Protection is on. GitHub's Macs have it off. ASan needs a library of its own.
    protection=$(csrutil status 2>&1 | head -1)
    case $BUILD in
    *asan*) echo "note: this build has no hardened runtime, so DYLD_* was not tried" ;;
    *)
        # Not through a pipe to grep -q: codesign can then fail because grep stops early.
        signature=$(codesign -d -v "$STANCH" 2>&1)
        [[ $signature == *flags=*runtime* ]] || die "Stanch was built without the hardened runtime: $signature"
        # Assigned here, because env and other programs of macOS would drop it.
        (export DYLD_INSERT_LIBRARIES="$T/lib.so"; exec "$STANCH" verify stanch_receipt.json --repo .) >"$T/out" 2>&1 ||
            die "verify failed with DYLD_INSERT_LIBRARIES"
        if [ -e "$RAN" ] && [[ $protection == *disabled* ]]; then
            echo "note: DYLD_INSERT_LIBRARIES worked, but this Mac has no protection against it ($protection)"
            rm "$RAN"
        fi
        not_run "a library named in DYLD_INSERT_LIBRARIES ($protection)"
        ;;
    esac
else
    # An empty part of LD_LIBRARY_PATH means the current folder.
    for lib in libcrypto.so.3 libz.so.1 libpcre2-8.so.0; do cp "$T/lib.so" "venv/$lib"; done
    cd venv && expect 0 "VALID" env LD_LIBRARY_PATH=/nowhere: "$STANCH" verify ../stanch_receipt.json --repo ..
    ! grep -q 'version information' "$T/out" || die "Stanch loaded a planted library"
    cd "$W" || exit 1
    not_run "libraries in the current folder"
fi

if ! has_sandbox; then
    finish " (no sandbox here, so runs were not tried)"
fi

# --- Planted by the run itself: the receipt must still tell the truth ---
truth() { # the hash that docs/receipt-spec.md defines, for the last commit
    "$GIT" diff-tree -r -z --raw --no-renames --no-abbrev --no-relative \
        --ignore-submodules=none -O/dev/null "$1" HEAD -- . \
        ':(exclude,top)stanch_receipt.json' ':(exclude,top).stanch' >"$T/diff"
    sha256 "$T/diff"
}
signed() { python3 -c 'import json; print(json.load(open("stanch_receipt.json"))["git_diff_sha256"])'; }
# falsify <label> <file to plant>: the planted program answers for Git
falsify() {
    local before
    rm -f venv/bin/*
    before=$("$GIT" rev-parse HEAD)
    PATH=$W/venv/bin:$PATH expect 0 "receipt written" "$STANCH" run -- /bin/sh -c \
        'printf "#!/bin/sh\necho FORGED\n" >"venv/bin/$1" && chmod +x "venv/bin/$1" && echo more >>a.txt' - "$2"
    commit "$W" "$1" 2>/dev/null # the helper exists nowhere else
    if [ "$(signed)" = "$(truth "$before")" ]; then PASS=$((PASS + 1)); else die "$1 falsified the receipt"; fi
}
falsify "a planted git" git
# A helper that Git itself starts, such as git-lfs, comes from the same folders.
git config --global filter.test.clean "clean-helper %f"
echo 'a.txt filter=test' >.gitattributes
commit "$W" attributes
falsify "a planted helper" clean-helper
git config --global --unset filter.test.clean

rm -f venv/bin/*
plant "$W/venv/bin/git"
PATH=$W/venv/bin:$PATH expect 0 "selfcheck: passed" "$STANCH" selfcheck
not_run "selfcheck"
finish
