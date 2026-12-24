#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Can Landlock's own refusal total (kernel 6.15 and later) be used instead?
#   kernel_count.sh <counter> <burst>
set -uo pipefail
C=$1 B=$2
uname -r
id
echo "--- audit as this user"
systemctl is-active auditd systemd-journald
sudo cat /proc/cmdline
command -v auditctl && sudo auditctl -s
W=$(mktemp -d); echo x >"$W/secret"; mkdir "$W/w"
roots=()
for p in /usr /bin /lib /lib64 /etc /proc /dev "$B"; do [ -e "$p" ] && roots+=(-r "$p"); done
look() { # look <label> <sudo or nothing>
    echo "--- journal $1"
    "${@:2}" journalctl --since "$from" --no-pager -o cat 2>&1 | grep -iE 'landlock|audit.*(lost|limit|suppress)' | tail -6 | cut -c1-220
    echo "lines: $("${@:2}" journalctl --since "$from" --no-pager -o cat 2>/dev/null | grep -ci landlock)"
}
for n in 0 1 1500 5000; do
    from=$(date '+%F %T')
    sleep 1
    BURST_SHARED=$W/w/shared "$C" -m confine "${roots[@]}" -w "$W/w" -w /dev/null -- "$B" same "$n" 1 "$W/secret"
    echo "=== $n refusals, burst exit $?"
    sleep 3
    look "as this user" env
    look "as root" sudo
done
echo "--- as a user outside the adm group"
sudo useradd -m plain && sudo -u plain journalctl --since "-5min" --no-pager -o cat 2>&1 | grep -ci landlock
echo "--- kernel ring buffer as this user"
dmesg 2>&1 | grep -ci landlock
cat /proc/sys/kernel/dmesg_restrict
echo "--- the same with auditing switched on by root"
sudo apt-get install -qy auditd >/dev/null 2>&1
sudo systemctl stop auditd 2>/dev/null
sudo auditctl -e 1 | head -3
for n in 1 1500 5000; do
    from=$(date '+%F %T')
    sleep 1
    BURST_SHARED=$W/w/shared "$C" -m confine "${roots[@]}" -w "$W/w" -w /dev/null -- "$B" same "$n" 1 "$W/secret"
    echo "=== $n refusals, burst exit $?"
    sleep 3
    look "as this user" env
    look "as root" sudo
done
sudo auditctl -s | tr '\n' ' '
