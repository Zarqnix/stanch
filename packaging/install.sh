#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Installs Stanch from this folder. On Linux, run it with sudo: Ubuntu 24.04 lets
# only a copy that belongs to root, with its AppArmor profile, create a sandbox.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
prefix=${PREFIX:-/usr/local}
install -d "$prefix/bin"
install -m 0755 "$here/stanch" "$prefix/bin/stanch"
if [ -e "$here/apparmor/stanch" ] && [ -e /etc/apparmor.d/abi/4.0 ]; then
    install -m 0644 "$here/apparmor/stanch" /etc/apparmor.d/stanch
    apparmor_parser -r /etc/apparmor.d/stanch
fi
echo "Installed $prefix/bin/stanch. Now run, as yourself: stanch selfcheck"
