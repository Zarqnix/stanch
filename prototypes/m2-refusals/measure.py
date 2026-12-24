# SPDX-License-Identifier: Apache-2.0
"""Compares refusals recorded in the macOS unified log with the true number.

usage: measure.py <burst binary> <output directory>
"""
import json, os, re, secrets, subprocess, sys, time

BURST, OUT = os.path.realpath(sys.argv[1]), sys.argv[2]
os.makedirs(OUT, exist_ok=True)
WS = os.path.realpath(OUT)
# name, mode, count, processes
CASES = [
    ("one", "same", 1, 1),
    ("same-1500", "same", 1500, 1),
    ("same-5000", "same", 5000, 1),
    ("distinct-1500", "distinct", 1500, 1),
    ("distinct-5000", "distinct", 5000, 1),
    ("write-5000", "write", 5000, 1),
    ("mixed-5000", "mixed", 5000, 1),
    ("procs8-5000", "distinct", 5000, 8),
    ("same-procs8-5000", "same", 5000, 8),
    ("distinct-20000", "distinct", 20000, 1),
]
DUP = re.compile(r"^(\d+) duplicate reports? for ")


def profile(tag):
    m = f'(with message "{tag}")'
    return f"""(version 1)
(deny default {m})
(allow process*)
(allow sysctl-read)
(allow mach-lookup)
(allow signal (target same-sandbox))
(allow file-read* file-write* (subpath "/dev"))
(allow file-read*)
(deny file-read* file-write* (regex #"/secret($|[.])") {m})
"""


def tally(text, tag):
    """Returns (plain lines, duplicate lines, sum of duplicates)."""
    plain = dup_lines = dup_sum = 0
    for line in text.splitlines():
        try:
            msg = json.loads(line).get("eventMessage") or ""
        except (ValueError, AttributeError):
            continue
        if tag not in msg:
            continue
        d = DUP.match(msg)
        if d:
            dup_lines += 1
            dup_sum += int(d.group(1))
        else:
            plain += 1
    return plain, dup_lines, dup_sum


def run(name, mode, count, procs):
    tag = "stanch-" + secrets.token_hex(8)
    base = os.path.join(OUT, name)
    start = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 1))
    pred = f'eventMessage CONTAINS "{tag}"'
    with open(base + ".stream", "wb") as f:
        live = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate", pred],
                                stdout=f, stderr=subprocess.STDOUT)
        time.sleep(1.5)
        t = time.time()
        p = subprocess.run(["/usr/bin/sandbox-exec", "-p", profile(tag), BURST, mode, str(count),
                            str(procs), os.path.join(WS, "secret")], capture_output=True, text=True)
        took = time.time() - t
        time.sleep(3)
        live.terminate()
        live.wait()
    truth = p.stdout.strip() or f"FAILED rc={p.returncode} {p.stderr.strip()[:200]}"
    t = time.time()
    s = subprocess.run(["/usr/bin/log", "show", "--style", "ndjson", "--info", "--debug", "--start",
                        start, "--predicate", pred], capture_output=True, text=True)
    show_t = time.time() - t
    with open(base + ".show", "w") as f:
        f.write(s.stdout)
    # Duplicate lines that do not carry the tag would otherwise be missed.
    d = subprocess.run(["/usr/bin/log", "show", "--style", "ndjson", "--start", start, "--predicate",
                        'eventMessage CONTAINS "duplicate report"'], capture_output=True, text=True)
    with open(base + ".dups", "w") as f:
        f.write(d.stdout)
    untagged = [l for l in d.stdout.splitlines() if "duplicate report" in l and tag not in l]
    a, b = tally(open(base + ".stream", errors="replace").read(), tag), tally(s.stdout, tag)
    ok = truth.isdigit() and int(truth) > 0
    verdict = lambda x: "EXACT" if ok and x[0] + x[2] == int(truth) else "WRONG"
    print(f"{name:18} true={truth:6} live={a[0]}+{a[2]}({a[1]} dup lines) {verdict(a)}  "
          f"show={b[0]}+{b[2]}({b[1]} dup lines) {verdict(b)}  untagged-dups={len(untagged)}  "
          f"burst={took:.2f}s show={show_t:.2f}s", flush=True)
    if s.returncode or s.stderr.strip():
        print("   log show:", s.returncode, s.stderr.strip()[:300])
    return base


if __name__ == "__main__":
    print("uid", os.getuid(), "groups", subprocess.run(["id", "-Gn"], capture_output=True, text=True).stdout.strip())
    last = None
    for c in CASES:
        base = run(*c)
        if c[0] in ("one", "same-1500", "distinct-1500"):
            for ext in ("stream", "show", "dups"):
                with open(f"{base}.{ext}", errors="replace") as f:
                    for line in f.read().splitlines()[:3]:
                        print(f"   {ext}: {line[:700]}")
