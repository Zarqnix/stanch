# SPDX-License-Identifier: Apache-2.0
"""Compares refusals recorded in the macOS unified log with the true number.

usage: measure.py <burst binary> <output directory> [case name prefix]
"""
import json, os, re, secrets, subprocess, sys, time

BURST, OUT = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
ONLY = sys.argv[3] if len(sys.argv) > 3 else ""
# name, mode, count, processes, pause in microseconds
CASES = [
    ("zero", "same", 0, 1, 0),
    ("one", "same", 1, 1, 0),
    ("same-1500", "same", 1500, 1, 0),
    ("same-5000", "same", 5000, 1, 0),
    ("distinct-1500", "distinct", 1500, 1, 0),
    ("distinct-5000", "distinct", 5000, 1, 0),
    ("distinct-5000-again", "distinct", 5000, 1, 0),
    ("write-5000", "write", 5000, 1, 0),
    ("mixed-5000", "mixed", 5000, 1, 0),
    ("procs8-5000", "distinct", 5000, 8, 0),
    ("same-procs8-5000", "same", 5000, 8, 0),
    ("distinct-20000", "distinct", 20000, 1, 0),
    ("slow-5000", "distinct", 5000, 1, 200),
]
DUP = re.compile(r"^(\d+) duplicate reports? for ")
KERNEL = 'processID == 0 AND senderImagePath ENDSWITH "/Sandbox"'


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


def events(text):
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and "eventType" in e:
            yield e


def tally(evs, tag):
    """Counts tagged reports, tagged duplicates, and duplicates without a tag."""
    n = {"plain": 0, "dup": 0, "untagged": 0, "other": 0}
    for e in evs:
        msg = e.get("eventMessage") or ""
        d = DUP.match(msg)
        if d and tag in msg:
            n["dup"] += int(d.group(1))
        elif d and ": burst(" in msg:
            n["untagged"] += int(d.group(1))
        elif tag in msg:
            n["plain"] += 1
            n["other"] += "/secret" not in msg
    return n


def merge(*sources):
    """Joins sources. One thread cannot log two events at the same clock tick."""
    seen = {}
    for text in sources:
        for e in events(text):
            seen[(e.get("machTimestamp"), e.get("threadID"), e.get("eventMessage"))] = e
    return seen.values()


def show(start, pred, *extra):
    return subprocess.run(["/usr/bin/log", "show", "--style", "ndjson", "--info", "--debug", *extra,
                           "--start", start, "--predicate", pred], capture_output=True, text=True)


def run(name, mode, count, procs, pause):
    tag = "stanch-" + secrets.token_hex(8)
    # A whole second of margin, because --start has one-second resolution.
    time.sleep(1.1)
    start = time.strftime("%Y-%m-%d %H:%M:%S")
    streamed = os.path.join(OUT, name + ".stream")
    with open(streamed, "wb") as f:
        live = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate", KERNEL],
                                stdout=f, stderr=subprocess.STDOUT)
        for _ in range(50):
            time.sleep(0.1)
            if os.path.getsize(streamed):
                break
        t = time.time()
        p = subprocess.run(["/usr/bin/sandbox-exec", "-p", profile(tag), BURST, mode, str(count),
                            str(procs), os.path.join(OUT, "secret"), str(pause)],
                           capture_output=True, text=True)
        end = time.time()
        shows = []
        for wait in (0, 2, 6):  # late events or lost ones?
            time.sleep(max(0, end + wait - time.time()))
            shows.append(show(start, KERNEL))
        live.terminate()
        live.wait()
    truth = int(p.stdout) if p.stdout.strip().isdigit() else None
    if truth != count:
        print(f"   note: {count} attempts, refused {truth}, rc={p.returncode} {p.stderr.strip()[:200]}")
    with open(streamed, errors="replace") as f:
        text = f.read()
    rows = [("live", tally(events(text), tag))]
    rows += [(f"show+{w}s", tally(events(s.stdout), tag)) for w, s in zip((0, 2, 6), shows)]
    rows.append(("merged", tally(merge(text, *(s.stdout for s in shows)), tag)))
    loss = show(start, "type == lossEvent", "--loss")
    lost = [e for e in events(loss.stdout) if "loss" in str(e.get("eventType")).lower()]
    print(f"{name:20} true={truth} burst={end - t:.2f}s loss-records={len(lost)}")
    for label, n in rows:
        got = n["plain"] + n["dup"] + n["untagged"] - n["other"]
        print(f"   {label:8} {'EXACT' if got == truth else 'WRONG'} {got} "
              f"= {n['plain'] - n['other']} lines + {n['dup']} tagged dups + {n['untagged']} untagged dups"
              f"   (+{n['other']} refusals outside the burst)")
    for e in lost[:2]:
        print("   loss:", json.dumps({k: v for k, v in e.items() if "loss" in k.lower()})[:300])
    for s in (*shows, loss):
        if s.returncode or s.stderr.strip():
            print("   log:", s.returncode, s.stderr.strip()[:200])
            break
    if name in ("one", "same-1500"):
        seen = [e["eventMessage"] for e in events(shows[-1].stdout) if e.get("eventMessage")]
        for msg in [m for m in seen if tag in m or ": burst(" in m][:5]:
            print("   sample:", repr(msg.replace(OUT, "<out>"))[:300])
    sys.stdout.flush()


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    # The files must exist: a missing file is "not found", not a refusal.
    for i in range(20000):
        open(f"{OUT}/secret.{i}", "w").close()
    open(f"{OUT}/secret", "w").close()
    print("uid", os.getuid(), "admin" if " admin " in subprocess.run(["id", "-Gn"], capture_output=True,
          text=True).stdout.replace("\n", " ") else "not admin")
    for c in CASES:
        if c[0].startswith(ONLY):
            run(*c)
