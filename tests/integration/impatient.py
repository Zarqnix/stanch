# SPDX-License-Identifier: Apache-2.0
"""Ends `stanch mcp` without waiting for it, in the way that is named, and prints
the receipt that it leaves behind.

usage: impatient.py <way> <stanch> [options...] -- <server...>
"""
import glob, os, signal, subprocess, sys, time

way, command = sys.argv[1], sys.argv[2:]
command.insert(1, "mcp")
before = set(glob.glob(".stanch/mcp/*.json"))
p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                     text=True, start_new_session=True)
p.stdin.write('{"jsonrpc":"2.0","id":1,"method":"tools/call"}\n')
p.stdin.flush()
if not p.stdout.readline():
    sys.exit("the server did not answer: " + p.stderr.read())
killed = time.time()
if way == "claude":  # Claude Code 2.1: SIGINT, SIGTERM after 0.1 s, SIGKILL after 0.4 s more
    p.send_signal(signal.SIGINT)
    time.sleep(0.1)
    p.send_signal(signal.SIGTERM)
    time.sleep(0.4)
    p.send_signal(signal.SIGKILL)
elif way == "insist":  # asks again and again, also while the receipt is being written
    while p.poll() is None and time.time() - killed < 4:
        p.send_signal(signal.SIGTERM)
        time.sleep(0.02)
elif way == "kill":
    p.send_signal(signal.SIGKILL)
elif way == "group":
    os.killpg(p.pid, signal.SIGKILL)
elif way == "gone":  # the client itself disappears, and with it every pipe
    p.stderr.close()
    p.stdout.close()
    p.stdin.close()
p.wait()
if way != "gone":
    # A client can wait for the output to end. It must not have to wait for the receipt.
    p.stdout.read()
    p.stderr.read()
    if time.time() - killed > 2 and way != "insist":
        sys.exit(f"the output stayed open for {time.time() - killed:.1f} s")
while time.time() - killed < 8:
    new = set(glob.glob(".stanch/mcp/*.json")) - before
    if new:
        print(new.pop())
        break
    time.sleep(0.05)
else:
    sys.exit("no receipt")
# Nothing of it may stay behind for longer than the limit.
def left():
    found = subprocess.run(["pgrep", "-f", command[-1]], capture_output=True, text=True).stdout
    return set(map(int, found.split())) - {os.getpid()}


while left():
    if time.time() - killed > 8:
        sys.exit("some of its processes are still running")
    time.sleep(0.05)
