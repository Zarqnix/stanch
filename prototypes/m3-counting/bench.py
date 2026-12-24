#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Wall-clock cost of counting. Runs the modes in turn, in a new order each round.

    bench.py <counter> <rounds> <npm|npm-net|make|configure> <source> <work dir> [readable dir...]
"""
import json, os, random, shutil, statistics, subprocess, sys, time

counter, rounds, kind, src, work = os.path.abspath(sys.argv[1]), int(sys.argv[2]), sys.argv[3], *map(os.path.abspath, sys.argv[4:6])
extra = [os.path.abspath(p) for p in sys.argv[6:]]
MODES = os.environ.get("MODES", "bare confine count count-stat").split()
jobs = os.environ.get("JOBS", str(os.cpu_count()))
cache = os.environ.get("npm_config_cache", os.path.expanduser("~/.npm"))
NPM = ["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error"]
COMMANDS = {
    "npm": [*NPM, "--offline"],
    "npm-net": [*NPM, "--cache", "TMP/cache"],
    "make": ["make", "-s", f"-j{jobs}", *os.environ.get("TARGET", "").split()],
    "configure": ["sh", "./configure"],
}
random.seed(1)
times, info = {m: [] for m in MODES}, {}
for r in range(rounds + 1):  # round 0 only warms the page cache
    for mode in random.sample(MODES, len(MODES)) if r else ["bare", MODES[-1]]:
        shutil.rmtree(work, ignore_errors=True)
        ws, tmp = os.path.join(work, "ws"), os.path.join(work, "tmp")
        shutil.copytree(src, ws, symlinks=True)
        os.mkdir(tmp)
        out = os.path.join(work, "out")
        roots = ["/usr", "/etc", "/proc", "/sys", "/bin", "/lib", "/lib64", "/opt", "/run", "/dev", *extra]
        args = [x for p in roots if os.path.exists(p) for x in ("-r", p)]
        args += [x for p in (ws, tmp, "/dev/null", "/dev/tty", *([cache] if kind == "npm" else [])) if os.path.exists(p)
                 for x in ("-w", p)]
        command = [a.replace("TMP", tmp) for a in COMMANDS[kind]]
        os.sync()
        t = time.monotonic()
        name, _, spin = mode.partition("-spin")
        p = subprocess.run([counter, "-m", name, *(["-s", spin] if spin else []), *(["-n"] if kind == "npm-net" else []), *args, "-o", out, "--", *command], cwd=ws,
                           env={**os.environ, "TMPDIR": tmp, "HOME": tmp}, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        t = time.monotonic() - t
        if p.returncode:
            sys.exit(f"{mode}: exit {p.returncode}\n{p.stdout.decode()[-3000:]}")
        info[mode] = json.load(open(out))
        if r:
            times[mode].append(t)
shutil.rmtree(work, ignore_errors=True)
base = statistics.median(times[MODES[0]])
sandbox = statistics.median(times["confine"]) if "confine" in times else base
print(f"{kind} {os.path.basename(src)} jobs={jobs} rounds={rounds}")
for m in MODES:
    v, med = sorted(times[m]), statistics.median(times[m])
    print(f"  {m:11s}median {med:7.2f}s  range {v[0]:6.2f}-{v[-1]:6.2f}  vs bare {med / base * 100 - 100:+6.1f}%"
          f"  vs confine {med / sandbox * 100 - 100:+6.1f}%  {info[m]}", flush=True)
