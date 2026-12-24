#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Finds out which Seatbelt rules this macOS version understands and how they act.
set -uo pipefail
W=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/sx.XXXXXX")" && pwd -P)
sw_vers -productVersion
try() { # try <rule>
    if out=$(/usr/bin/sandbox-exec -p "(version 1)(allow default)$1" /usr/bin/true 2>&1); then
        echo "ok    $1"
    else
        echo "FAIL  $1 :: ${out:0:160}"
    fi
}
# shellcheck disable=SC2016
while IFS= read -r rule; do try "$rule"; done <<'R'
(deny file-ioctl (ioctl-command (_IO "h" 4)))
(deny file-ioctl (ioctl-command (_IOW "t" 114 1)))
(deny file-ioctl (ioctl-command TIOCSTI))
(deny file-ioctl (literal "/dev/dtracehelper") (with no-log))
(deny file-ioctl (with no-log) (literal "/dev/dtracehelper"))
(deny file-link (regex #"/x$"))
(deny file-clone (regex #"/x$"))
(deny file-map-executable (regex #"/x$"))
(deny dynamic-code-generation)
(deny system-fsctl)
(deny system-socket)
(deny pseudo-tty)
(deny process-info* (target others))
(deny process-info* (target same-sandbox))
(deny signal (target others))
(deny user-preference-read)
(deny ipc-posix-sem)
(deny ipc-posix-shm*)
(deny ipc-sysv*)
(deny iokit-open)
(deny appleevent-send)
(deny lsopen)
(deny process-exec-interpreter)
(deny sysctl-read (sysctl-name-prefix "kern.proc"))
(deny sysctl-read (sysctl-name "kern.procargs2"))
(deny network-outbound (remote unix-socket))
(deny network-outbound (remote ip))
(deny network-inbound (local ip))
(deny network-bind (local ip))
(deny file-read* (extension "com.apple.sandbox.pty"))
(deny file-write* (regex #"ſ|K|ﬁ"))
(deny file-write* (regex #"/[.][Gg][Ii][Tt]/(config|hooks(/|$))"))
(deny file-write* (regex #"/\.git(/|$)") (with message "m"))
(deny nvram*)
(deny mach-register)
(deny mach-priv*)
(deny file-search)
(deny file-test-existence)
(deny process-codesigning-status*)
R

cd "$W" || exit 1
echo secret >.env
echo cfg >config
mkdir d
P='(version 1)(allow default)
(deny file-read-data file-write* (regex #"/[.]env$"))
(deny file-write* (regex #"/config$"))
(deny file-write* (regex #"ſ|K|ﬁ|ﬆ"))'
t() { # t <name> <command>
    if /usr/bin/sandbox-exec -p "$P" /bin/sh -c "$2" >"$W/o" 2>&1; then echo "ALLOWED $1"; else echo "refused $1 :: $(head -c 120 "$W/o")"; fi
}
t "read .env" 'cat .env'
t "read .ENV" 'cat .ENV'
t "hard link .env" 'ln .env l1 && cat l1'
t "hard link config" 'ln config l2 && echo x >>l2'
t "clone .env" 'cp -c .env l3'
t "rename .env" 'mv .env l4'
t "stat .env" 'stat .env'
t "create Config" 'rm -f zz; mkdir q && echo x >q/Config'
t "create conﬁg" 'echo x >d/conﬁg'
t "create via long s" 'echo x >d/teſt'
# Which forms of a rule match characters outside ASCII? "plain" must stay allowed.
bytes() {
    local p="(version 1)(allow default)(deny file-write* (regex #\"$1\"))" n r=""
    for n in plain sxs 'xſx' 'xKx' 'xﬁx' 'xﬆx' 'xéx'; do
        if /usr/bin/sandbox-exec -p "$p" /bin/mkdir "b/$n" 2>/dev/null; then r="$r $n:allowed" && rmdir "b/$n"; else r="$r $n:refused"; fi
    done
    echo "  $1 ->$r"
}
mkdir b
echo "regex forms:"
for f in 'ſ' 'ſ|K' 'ſ|K|ﬁ|ﬆ' '[^ -~]' '/x([Ss]|..)x$' '/x...x$' '/x(([Ss]|..)|...)x$'; do bytes "$f"; done
echo "folding, unsandboxed:"
for n in 'conﬁg:config' 'ſettings:settings' 'hooKs:hooks' 'ﬆanch:stanch' 'co​nfig:config' 'CONFIG:config'; do
    mkdir f && echo 1 >"f/${n%%:*}"
    if [ -e "f/${n##*:}" ]; then echo "  SAME      ${n%%:*} = ${n##*:}"; else echo "  different ${n%%:*}"; fi
    rm -r f
done
D='(version 1)(allow default)(deny file-read* (subpath "'$W'/d"))'
echo hi >d/file
for p in "$W/d/file" "/System/Volumes/Data$W/d/file" "/.vol/$(stat -f '%d/%i' d/file)"; do
    if /usr/bin/sandbox-exec -p "$D" /bin/cat "$p" >/dev/null 2>&1; then echo "ALLOWED alias ${p#"$W"}"; else echo "refused alias ${p#"$W"}"; fi
done

cat >c.c <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <string.h>
extern int sandbox_check(pid_t, const char *, int, ...);
extern const int SANDBOX_CHECK_NO_REPORT;
/* c <pid of a confined process> <allowed> <denied> ... */
int main(int c, char **v) {
    pid_t pid = atoi(v[1]);
    const char *ops[] = {"file-write-data", "file-write*", "file-write-create", "file-read-data"};
    int fl[] = {1, 1 | SANDBOX_CHECK_NO_REPORT};
    for (int k = 0; k < 2; k++)
        for (int o = 0; o < 4; o++)
            for (int a = 2; a < c; a++) {
                errno = 0;
                int r = sandbox_check(pid, ops[o], fl[k], v[a]), e = errno;
                errno = 0;
                int q = sandbox_check(getpid(), ops[o], fl[k], v[a]);
                printf("%-18s flags %#x %-10s confined %d (errno %d)  self %d (errno %d)\n", ops[o], (unsigned)fl[k], strrchr(v[a], '/') + 1, r, e, q, errno);
            }
    printf("any sandbox: confined %d self %d\n", sandbox_check(pid, NULL, 0), sandbox_check(getpid(), NULL, 0));
    return 0;
}
C
cc -o c c.c || echo "sandbox_check does not link"
mkdir in out; echo x >in/f; echo x >out/g
F='(version 1)(deny default)(allow process* file-read* sysctl-read mach-lookup)(allow file-write* (subpath "'$W'/in"))'
/usr/bin/sandbox-exec -p "$F" /usr/bin/perl -e 'use POSIX; exit if fork; setsid; exit if fork; sleep 8' &
sleep 1.5
echo "asking about a detached confined process (want: in and f 0, out and g 1, self 0):"
./c "$(pgrep -f 'exit if fork; sleep 8' | tail -1)" "$W/in" "$W/out" "$W/in/f" "$W/out/g" "$W/in/none"
echo "log --start formats:"
for s in "$(date '+%Y-%m-%d %H:%M:%S%z')" "@$(date +%s)"; do
    /usr/bin/log show --style ndjson --start "$s" --predicate 'processID == 0' 2>&1 | tail -1 | cut -c1-160
done
echo "nested sandbox:"
/usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/sandbox-exec -p '(version 1)(allow default)' /usr/bin/true; echo "exit $?"
/usr/bin/sandbox-exec -p '(version 1)(nonsense)' /usr/bin/true; echo "bad profile exit $?"
cd / && rm -rf "$W"
