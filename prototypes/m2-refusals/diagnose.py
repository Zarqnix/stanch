# SPDX-License-Identifier: Apache-2.0
"""Tests the counting rule: every result must be exact or null, never wrong.

usage: diagnose.py <burst binary> <output directory> [rounds]
"""
import collections, json, os, re, secrets, subprocess, sys, time

BURST, OUT = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
ROUNDS = int(sys.argv[3]) if len(sys.argv) > 3 else 2
CASES = [  # name, mode, count, processes
    ("one", "same", 1, 1),
    ("same-1500", "same", 1500, 1),
    ("distinct-300", "distinct", 300, 1),
    ("distinct-1500", "distinct", 1500, 1),
    ("distinct-1500", "distinct", 1500, 1),
    ("distinct-5000", "distinct", 5000, 1),
]
DUP = re.compile(r"^(\d+) duplicate reports? for ")
ID = re.compile(r"/secret(?:\.(\d+))?(?=\s|$)")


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
(deny file-read* file-write* (regex #"/(secret|marker)($|[.])") {m})
"""


def events(text):
    for line in text.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict) and "eventType" in e:
            yield e


def show(start, *extra):
    return subprocess.run(["/usr/bin/log", "show", "--style", "ndjson", "--info", "--debug", *extra,
                           "--start", start], capture_output=True, text=True).stdout


def sandboxed(tag, *args):
    return subprocess.run(["/usr/bin/sandbox-exec", "-p", profile(tag), BURST, *args],
                          capture_output=True, text=True).stdout.strip()


def count(evs, tag):
    lines, dups, ids = 0, 0, collections.Counter()
    for e in evs:
        msg = e.get("eventMessage") or ""
        if tag not in msg or "/secret" not in msg:
            continue
        d = DUP.match(msg)
        n = int(d.group(1)) if d else 1
        lines, dups = lines + (not d), dups + (n if d else 0)
        i = ID.search(msg)
        ids[i.group(1) if i else "?"] += n
    return lines, dups, ids


def key(e):
    # Thread IDs can differ between the two logs, so they are left out.
    return e.get("machTimestamp"), e.get("eventMessage")


def decide(tag, streamed, start, deadline=20):
    """The rule under test: an exact count, or None with a reason."""
    t = time.time()
    while True:
        saved = list(events(show(start, "--predicate", f'eventMessage CONTAINS "{tag}" AND processID == 0')))
        markers = sum("/marker." in (e.get("eventMessage") or "") for e in saved)
        behind = len({key(e) for e in streamed} - {key(e) for e in saved})
        if (markers == 3 and behind == 0) or time.time() - t > deadline:
            break
        time.sleep(1)
    waited = time.time() - t
    loss = [e for e in events(show(start, "--loss", "--predicate", "type == lossEvent"))
            if "loss" in str(e["eventType"]).lower()]
    lines, dups, _ = count(saved, tag)
    why = [w for w, bad in ((f"markers {markers}/3", markers != 3),
                            (f"{behind} live events not saved", behind > 0),
                            (f"{len(loss)} loss records", bool(loss))) if bad]
    return lines + dups, why, waited


def run(name, mode, n, procs):
    tag = "stanch-" + secrets.token_hex(8)
    time.sleep(1.1)
    start = time.strftime("%Y-%m-%d %H:%M:%S")
    path = os.path.join(OUT, "live")
    with open(path, "wb") as f:
        live = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate",
                                 f'eventMessage CONTAINS "{tag}" AND processID == 0'],
                                stdout=f, stderr=subprocess.STDOUT)
        for _ in range(50):
            time.sleep(0.1)
            if os.path.getsize(path):
                break
        truth = int(sandboxed(tag, mode, str(n), str(procs), os.path.join(OUT, "secret"), "0"))
        # Different refusals at the end release the last report, which macOS holds back.
        for i in range(3):
            sandboxed(tag, "same", "1", "1", os.path.join(OUT, f"marker.{i}"), "0")
        time.sleep(1)
        live.terminate()
        live.wait()
    with open(path, errors="replace") as f:
        streamed = list(events(f.read()))
    got, why, waited = decide(tag, streamed, start)
    lines, dups, _ = count(streamed, tag)
    first = "null" if why else "EXACT" if got == truth else "WRONG"
    if not why:  # Stricter rule: look again later. Nothing may have changed.
        time.sleep(6)
        again, why, _ = decide(tag, streamed, start)
        if again != got:
            why.append(f"count moved from {got} to {again}")
    verdict = ("null " if why else "EXACT" if got == truth else "WRONG")
    print(f"{verdict} {name:14} true={truth} saved={got} live={lines + dups} waited={waited:.1f}s first-look={first} {'; '.join(why)}",
          flush=True)
    return verdict.strip()


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for name in ["secret", *(f"secret.{i}" for i in range(5000)), *(f"marker.{i}" for i in range(3))]:
        open(f"{OUT}/{name}", "w").close()
    results = collections.Counter(run(*c) for _ in range(ROUNDS) for c in CASES)
    print("total:", dict(results))
    sys.exit(1 if results["WRONG"] else 0)
