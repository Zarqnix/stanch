# SPDX-License-Identifier: Apache-2.0
"""Finds which refusals the log misses, and whether macOS admits to losing them.

usage: diagnose.py <burst binary> <output directory>
"""
import collections, json, os, re, secrets, subprocess, sys, time

BURST, OUT = os.path.realpath(sys.argv[1]), os.path.realpath(sys.argv[2])
CASES = [  # name, mode, count, processes
    ("one", "same", 1, 1),
    ("one", "same", 1, 1),
    ("same-1500", "same", 1500, 1),
    ("same-5000", "same", 5000, 1),
    ("distinct-1500", "distinct", 1500, 1),
    ("distinct-5000", "distinct", 5000, 1),
    ("distinct-5000", "distinct", 5000, 1),
    ("procs2-5000", "distinct", 5000, 2),
    ("procs8-5000", "distinct", 5000, 8),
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


def clean(msg):
    return repr(msg.replace(OUT, "<out>"))[:260]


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


def run(name, mode, n, procs, first):
    tag = "stanch-" + secrets.token_hex(8)
    time.sleep(1.1)
    start = time.strftime("%Y-%m-%d %H:%M:%S")
    path = os.path.join(OUT, "live")
    with open(path, "wb") as f:
        live = subprocess.Popen(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate",
                                 f'eventMessage CONTAINS "{tag}"'], stdout=f, stderr=subprocess.STDOUT)
        for _ in range(50):
            time.sleep(0.1)
            if os.path.getsize(path):
                break
        truth = sandboxed(tag, mode, str(n), str(procs), os.path.join(OUT, "secret"), "0")
        # Different refusals, to push out any pending "duplicate reports" line.
        for i in range(3):
            sandboxed(tag, "same", "1", "1", os.path.join(OUT, f"marker.{i}"), "0")
        time.sleep(2)
        live.terminate()
        live.wait()
    with open(path, errors="replace") as f:
        streamed = list(events(f.read()))
    saved = list(events(show(start, "--predicate", f'eventMessage CONTAINS "{tag}" AND processID == 0')))
    loss = [e for e in events(show(start, "--loss", "--predicate", "type == lossEvent"))
            if "loss" in str(e["eventType"]).lower()]
    print(f"{name:14} true={truth} loss-records={len(loss)}")
    for label, evs in (("live", streamed), ("saved", saved)):
        lines, dups, ids = count(evs, tag)
        markers = sum("/marker." in (e.get("eventMessage") or "") for e in evs)
        missing = [str(i) for i in range(n) if ids[str(i)] == 0] if mode == "distinct" else []
        extra = [k for k, v in ids.items() if v > 1] if mode == "distinct" else []
        print(f"   {label:6} {'EXACT' if str(lines + dups) == truth else 'WRONG'} {lines + dups} = {lines} "
              f"lines + {dups} dups, markers={markers}/3, missing={len(missing)}{missing[:6]} "
              f"counted-twice={len(extra)}{extra[:4]}")
    if first:
        # Everything any process logged about this run, tagged or not.
        for e in events(show(start, "--predicate",
                             'eventMessage CONTAINS "burst(" OR eventMessage CONTAINS "marker."')):
            by = os.path.basename(e.get("processImagePath") or "?")
            if by != "log":
                print(f"   raw: [{by} {e.get('subsystem')} thread={e.get('threadID')}] {clean(e['eventMessage'])}")
    a = {e["eventMessage"]: e for e in streamed if e.get("eventMessage")}
    for e in saved:
        o = a.get(e.get("eventMessage"))
        if o and (o["machTimestamp"], o["threadID"]) != (e["machTimestamp"], e["threadID"]):
            print("   key differs:", o["machTimestamp"], o["threadID"], "/", e["machTimestamp"], e["threadID"])
            break
    others = [e["eventMessage"] for e in saved if not re.search(r"/(secret|marker)", e.get("eventMessage") or "")]
    if others:
        print(f"   outside the burst: {len(others)}, e.g. {clean(others[0])}")
    sys.stdout.flush()


if __name__ == "__main__":
    os.makedirs(OUT, exist_ok=True)
    for name in ["secret", *(f"secret.{i}" for i in range(5000)), *(f"marker.{i}" for i in range(3))]:
        open(f"{OUT}/{name}", "w").close()
    for i, c in enumerate(CASES):
        run(*c, i < 2)
