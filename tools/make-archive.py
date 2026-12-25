#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""make-archive.py <stanch binary> <output directory>

Packs a release archive. The same input gives the same bytes: entries are in a
fixed order, belong to nobody, and carry the time of the commit, not of the build.
Prints the archive's name."""
import gzip, hashlib, io, os, platform, subprocess, sys, tarfile

binary, out = sys.argv[1], sys.argv[2]
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
version = subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout.split()[1]
system = {"Linux": "linux", "Darwin": "macos"}[platform.system()]
arch = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "arm64", "arm64": "arm64"}[platform.machine().lower()]
name = f"stanch-{version}-{system}-{arch}"
when = int(os.environ.get("SOURCE_DATE_EPOCH") or
           subprocess.run(["git", "-C", root, "log", "-1", "--format=%ct"], capture_output=True, text=True, check=True).stdout)
entries = [("stanch", binary, 0o755), ("LICENSE", f"{root}/LICENSE", 0o644), ("README.md", f"{root}/README.md", 0o644),
           ("install.sh", f"{root}/packaging/install.sh", 0o755)]
if system == "linux":
    entries.append(("apparmor/stanch", f"{root}/packaging/apparmor/stanch", 0o644))

def add(tar, path, mode, data=None):
    info = tarfile.TarInfo(f"{name}/{path}" if path else name)
    info.mtime, info.mode, info.uid, info.gid, info.uname, info.gname = when, mode, 0, 0, "", ""
    if data is None:
        info.type = tarfile.DIRTYPE
        tar.addfile(info)
    else:
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

raw = io.BytesIO()
with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
    add(tar, "", 0o755)
    for directory in sorted({os.path.dirname(p) for p, _, _ in entries} - {""}):
        add(tar, directory, 0o755)
    for path, source, mode in sorted(entries):
        add(tar, path, mode, open(source, "rb").read())
os.makedirs(out, exist_ok=True)
target = os.path.join(out, name + ".tar.gz")
with open(target, "wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, compresslevel=9, mtime=0) as z:
    z.write(raw.getvalue())
print(f"{hashlib.sha256(open(target, 'rb').read()).hexdigest()}  {name}.tar.gz")
