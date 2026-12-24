#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Runs real programs twice, once counted by strace and once by the prototype.

Most of /etc is left out of the sandbox, so that there is something to refuse."""
import concurrent.futures, json, os, re, shutil, subprocess, sys, tempfile

counter = os.path.abspath(sys.argv[1])
extra = [x for p in sys.argv[2:] for x in ("-r", os.path.abspath(p))]
source = open(__file__.replace("compare_strace.py", "counter.c")).read()
lists = re.findall(r"static const int (core|stats|blocked)\[\] = \{(.*?)\};", source, re.S)
names = {k: re.findall(r"__NR_(\w+)", v) for k, v in lists}
PROGRAMS = {
    "shell": "for f in /etc/*; do cat $f; done; ls -R /etc /root; mkdir /etc/x /usr/x; rm -f /usr/bin/env; true",
    "python": "python3 -c 'import ssl, json, sqlite3, urllib.request, site; import tempfile; tempfile.mkstemp()'",
    "perl": "perl -MPOSIX -MFile::Find -e 'find(sub { open(my $f, q(<), $_) }, q(/etc)); chdir q(/root)'",
    "compile": "cp -r $SRC w && cd w && make -s -j4 build/stanch",
    "git": "git init -q r && cd r && echo a >a && git add a && git -c user.name=a -c user.email=a@b.c commit -qm a && git log",
}
def confined(ws):
    roots = [x for p in ("/usr", "/bin", "/lib", "/lib64", "/proc", "/dev", "/etc/alternatives") if os.path.exists(p) for x in ("-r", p)]
    return [*roots, *extra, "-w", ws, "-w", "/dev/null", "--", "/bin/sh", "-c"]
def run(name):
    script, got = PROGRAMS[name], []
    for tool in ("strace", "count"):
        with tempfile.TemporaryDirectory(dir=os.getcwd()) as top:
            ws, out = os.path.join(top, "w"), os.path.join(top, "out")
            os.mkdir(ws)
            env = {**os.environ, "HOME": ws, "TMPDIR": ws, "SRC": os.environ.get("SRC", "")}
            quiet = dict(cwd=ws, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=100)
            if tool == "strace":
                known = "?" + ",?".join(names["core"] + names["blocked"])
                subprocess.run(["strace", "-f", "--seccomp-bpf", "-qq", "-e", "signal=none", "-e", f"trace={known}", "-o", out,
                                counter, "-m", "confine", *confined(ws), script], **quiet)
                lines = open(out, errors="replace").read().splitlines()
                got.append(sum(bool(re.search(r"= -1 (EACCES|EPERM|EROFS) ", l)) for l in lines))
            else:
                subprocess.run([counter, "-m", "count", "-s", os.environ.get("SPIN", "0"), "-o", out, *confined(ws), script], **quiet)
                c = json.load(open(out))
                got.append(c["refused"] + c["blocked"])
    return name, got
bad = 0
with concurrent.futures.ThreadPoolExecutor(3) as pool:
    for name, (a, b) in pool.map(run, PROGRAMS):
        bad += a != b
        print(f"{name:8s} strace {a:6d}  prototype {b:6d}  {'same' if a == b else 'DIFFERENT'}", flush=True)
sys.exit(bad > 0)
