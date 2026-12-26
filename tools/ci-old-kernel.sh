#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# ci-old-kernel.sh <stanch>: boots Ubuntu 22.04's original 5.15 kernel in a virtual
# machine and confirms that Stanch refuses to run there. Its Landlock is too old.
# For an Ubuntu 22.04 CI machine: it installs packages.
set -euo pipefail
if [ "${GITHUB_ACTIONS:-}" != true ]; then
    echo "$0 runs only on GitHub's machines" >&2
    exit 1
fi
stanch=$(realpath "$1")
sudo apt-get install -qy qemu-system-x86 busybox-static cpio >/dev/null
work=$(mktemp -d)
cd "$work"
image=$(apt-cache depends linux-image-generic | sed -n 's/.*Depends: \(linux-image-5\.15[^ ]*\)$/\1/p' | head -n 1)
[ -n "$image" ] || { echo "no 5.15 kernel is offered here" >&2; exit 1; }
apt-get download -q "$image" >/dev/null
dpkg -x linux-image-*.deb kernel
echo "kernel: $image"

mkdir -p root/bin root/proc root/dev root/tmp root/home/user/work root/etc
cp /bin/busybox root/bin/
cp "$stanch" root/bin/stanch
cp "$(command -v git)" root/bin/git
# The libraries that both need, at the same places.
for f in "$stanch" "$(command -v git)"; do ldd "$f"; done | grep -oE '/[^ ]+' | sort -u |
    while read -r lib; do mkdir -p "root$(dirname "$lib")" && cp -L "$lib" "root$lib"; done
echo 'user:x:1000:1000::/home/user:/bin/sh' >root/etc/passwd
# Stanch refuses to run as root for another reason, so this must be a normal user.
cat >as-user.c <<'C'
#include <grp.h>
#include <unistd.h>
int main(int c, char **v) {
    if (c < 2 || setgroups(0, 0) || setgid(1000) || setuid(1000)) return 125;
    execv(v[1], v + 1);
    return 126;
}
C
cc -static -o root/bin/as-user as-user.c
cat >root/init <<'I'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin HOME=/home/user
mount -t proc proc /proc
mount -t devtmpfs dev /dev
chown -R 1000:1000 /home/user
chmod 1777 /tmp
cd /home/user/work
echo "RESULT kernel $(uname -r)"
as-user /bin/stanch --version 2>&1 | sed 's/^/RESULT /'
as-user /bin/stanch run -- /bin/touch ran 2>&1 | sed 's/^/RESULT /'
as-user /bin/stanch run -- /bin/touch ran >/dev/null 2>&1
echo "RESULT run exit $?"
as-user /bin/stanch selfcheck >/dev/null 2>&1
echo "RESULT selfcheck exit $?"
[ -e ran ] && echo "RESULT the command RAN"
[ -e stanch_receipt.json ] && echo "RESULT a receipt was WRITTEN"
echo "RESULT done"
poweroff -f
I
chmod +x root/init
# As on a real system, the programs belong to root. Stanch trusts no other Git.
chmod -R go-w root
(cd root && find . | cpio -o -H newc --quiet -R root:root) | gzip -1 >initrd.gz
# Works without hardware virtualization too, only more slowly. The output belongs to
# this user, not to root.
# shellcheck disable=SC2024
sudo timeout 300 qemu-system-x86_64 -machine accel=kvm:tcg -cpu max -m 1024 -nographic -no-reboot \
    -kernel kernel/boot/vmlinuz-* -initrd initrd.gz -append "console=ttyS0 quiet panic=-1" </dev/null >console.log 2>&1 || true
tr -d '\r' <console.log | sed -n 's/^.*RESULT /  /p' | tee result.txt
check() { grep -qE -- "$1" result.txt || { echo "missing: $1" >&2; tail -n 30 console.log >&2; exit 1; }; }
check "^  kernel 5\.15\."
check "Landlock version 1, and Stanch needs"
check "^  run exit 71$"
check "^  selfcheck exit 71$"
check "^  done$"
if grep -qE "RAN|WRITTEN" result.txt; then echo "Stanch did not refuse" >&2; exit 1; fi
echo "ok   refused on a real 5.15 kernel, exit 71"
