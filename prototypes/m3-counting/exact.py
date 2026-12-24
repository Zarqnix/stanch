#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compares the tracer's count with what the test program saw itself."""
import collections, concurrent.futures, json, os, struct, subprocess, sys, tempfile

counter, burst, rounds = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), int(sys.argv[3])
CASES = [("same", 0, 1), ("same", 1, 1), ("same", 1500, 1), ("same", 5000, 1), ("mixed", 1500, 1),
         ("mixed", 5000, 1), ("threads", 5000, 8), ("forks", 5000, 8), ("tiny", 1500, 1),
         ("signals", 5000, 1), ("stops", 5000, 1), ("exec", 1500, 1), ("killed", 1, 4)]
wrong = 0
with tempfile.TemporaryDirectory(dir=os.getcwd()) as top:
    secret = os.path.join(top, "secret")
    open(secret, "w").write("x")
    ws = os.path.join(top, "ws")
    os.mkdir(ws)
    roots = [x for r in ("/usr", "/etc", "/proc", "/bin", "/lib", "/lib64", burst)
             if os.path.exists(r) for x in ("-r", r)]

    def run(job):
        mode, (kind, n, workers) = job
        result, wrong = collections.Counter(), 0
        for i in range(rounds):
            shared = os.path.join(ws, f"shared-{mode}-{kind}-{n}")
            out = os.path.join(top, f"out-{mode}-{kind}-{n}")
            if os.path.exists(shared):
                os.unlink(shared)
            p = subprocess.run([counter, "-m", mode, "-s", os.environ.get("SPIN", "0"), *roots, "-w", ws, "-w", "/dev/null", "-o", out, "--",
                                burst, kind, str(n), str(workers), secret],
                               env={**os.environ, "BURST_SHARED": shared}, timeout=60)
            truth = struct.unpack("q", open(shared, "rb").read(8))[0]
            c = json.load(open(out))
            diff = c["refused"] + c["blocked"] - truth
            slack = workers if kind == "killed" else 0
            expected = kind == "killed" or truth == n // workers * workers * (3 if kind == "exec" else 1)
            bad = p.returncode != 0 or not 0 <= diff <= slack or not expected
            wrong += bad
            result[("WRONG " if bad else "") + f"difference {diff:+d}"] += 1
        return f"{mode:11s}{kind:9s}n={n:<6d}workers={workers} true={truth:<7d}{dict(result)}", wrong

    with concurrent.futures.ThreadPoolExecutor(int(sys.argv[4]) if len(sys.argv) > 4 else 3) as pool:
        for line, bad in pool.map(run, [(m, c) for m in ("count", "count-stat") for c in CASES]):
            print(line, flush=True)
            wrong += bad
print(f"{wrong} wrong")
sys.exit(wrong > 0)
