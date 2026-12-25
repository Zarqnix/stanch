# Milestone 3 review: Linux sandbox

| | |
|---|---|
| Status | **Approved on 2026-12-25**, with the stricter rule for R13. See section 7 |
| Date | 2026-12-25 |
| Branch | [`m3-linux-sandbox`](https://github.com/Zarqnix/stanch/tree/m3-linux-sandbox), not merged into `main` |
| Tested on | GitHub's Ubuntu 22.04 (kernel 6.8) and 24.04 (kernel 7.0) machines, each on x86_64 and arm64 |
| Not tested on | Any desktop or server installation. See section 4 |
| Design | [DESIGN.md](../DESIGN.md), sections 6.2 and 6.3 |
| CI | [Runs for this branch](https://github.com/Zarqnix/stanch/actions?query=branch%3Am3-linux-sandbox). I ask for approval only when every job has passed on its last commit |

**Summary:** `stanch run` now confines a command on Linux with namespaces, Landlock and seccomp, and signs a receipt. Counting refusals is opt-in, as you decided in R11. No AI agent has been tested in it yet.

---

## 1. Your requirements

| Requirement | Result |
|---|---|
| Namespaces, Landlock and seccomp | Done. All three are mandatory, and each is checked before the command starts |
| AppArmor profile for Ubuntu 24.04 | Done. `sudo make install` installs it |
| Exit 71 when containment is unavailable, with no fallback | **Pass.** See section 2 |
| Escape suite | **Pass.** 151 checks on each of four machine types, with GCC and Clang builds |
| Cross-platform receipt verification | Receipts now come from real sandboxed runs on Linux and macOS, and every platform checks all of them |

| Requirement (R11) | Result |
|---|---|
| Default runs record null in both fields, with no `ptrace` | **Pass.** `selfcheck` confirms that nothing traces the command. A leak-checked program and `strace` work inside |
| `--count-refusals` records the exact number in both fields | **Pass.** Exact at 0, 1, 1,500 and 5,000 on every machine |
| `selfcheck` exercises both paths | **Pass.** Two bursts without counting, six with |
| Never sign a partial minimum | **Enforced.** `verify` rejects a Linux receipt whose two fields differ, and Stanch refuses to sign one. The Python verifier, the specification and the test vectors match |

---

## 2. Failing closed

| Situation | Result |
|---|---|
| Ubuntu 24.04 without the AppArmor profile | Exit 71, with a message naming AppArmor. Nothing runs and no receipt is written. CI checks this on every 24.04 job |
| Any single setup step fails | A test tool makes each system call that builds the sandbox fail, one at a time: about 430 steps on each machine. **The command never started** |
| Landlock missing or too old | Exit 71. Tested by making the Landlock call fail. Milestone 5 later confirmed it on a real 5.15 kernel |
| Run as root, nested inside another Stanch, or with its private folder inside the workspace | Exit 71 |

The step-by-step test found three real gaps, all fixed: 26 steps whose failure had been ignored, and two places where "the kernel gave no answer" was treated as "nothing to protect".

---

## 3. What the escape suite covers

| Area | Examples |
|---|---|
| Ordinary work | Files, `git commit`, `cc`, Python threads and processes, a local test server, redirected files |
| Secrets | `.env` by direct read, symbolic link, hard link, copy, rename, `chmod` and `/proc` paths; the signing key |
| Outside the workspace | `/home`, `/run`, `/sys`, `/var/log` and `/boot` are absent; `/etc` and `/usr` are read-only; files the caller had open |
| Planted code | `.git/config`, hooks, nested repositories, `.vscode`, `.claude/settings.json`, `.mcp.json`, Git filters after the run |
| Network | TCP, UDP, IPv6, abstract sockets and unusual socket types are blocked. `--net=allow` works |
| Privileges | New namespaces, mounts, `sudo`, capabilities, other users' processes |
| Clean-up | Background and detached processes, `SIGINT`, `SIGTERM`, `SIGHUP`, and even `SIGKILL` of Stanch |
| Terminal | Typing into the terminal is refused; `Ctrl-C` and `Ctrl-Z` work; shells can manage jobs |

The whole suite also passes under ASan and UBSan, apart from the step-by-step failures, which cannot run with them.

---

## 4. Limits to know about

1. **Protected names created deep in the workspace are renamed afterwards, not refused.** Linux cannot refuse a file by name wherever it appears, as macOS can. Existing protected files, and the well-known names at the top, are protected during the run. If a command creates `sub/.vscode` or a new nested `.git`, Stanch renames it to `<name>.stanch-blocked` when the run ends, and says so. An editor watching the folder could act on it before then. **Decided in R13:** such a run also gets no receipt, and exits with 70.
2. **Not tested on a desktop or server.** I have no `sudo` on the development machine, so its AppArmor blocks the sandbox. In particular, Ubuntu 24.04 with its own 6.8 kernel is untested as a whole: GitHub's 24.04 machines run kernel 7.0.
3. **Real agents are untested**, as on macOS.
4. **If Stanch itself is killed with `SIGKILL`,** every process still ends, but Stanch cannot tidy up. Empty placeholder files such as `.vscode` and `.mcp.json` stay in the workspace, and a private folder stays in the temporary directory.
5. **`--net=allow` shares the host's network,** including services on `localhost`. On kernels before 6.12 it also leaves the host's abstract sockets reachable.
6. **Walking the workspace takes time** in very large trees. I have not measured it.
7. **A Git directory inside the workspace that is not called `.git`** cannot be protected, so Stanch refuses to run there.
8. **`--count-refusals` is accepted on macOS** and changes nothing there.
9. **`stanch mcp` and `--net-allow` still refuse to run.** Both belong to Milestone 4.

---

## 5. Changes from the approved design

| Change | Reason |
|---|---|
| Counting is opt-in (R11) | Cost, and broken debuggers and leak checks |
| On Linux the two refusal fields must be equal | So that no partial minimum can be signed or accepted |
| Protected names are handled in three steps, the last after the run | Linux has no rule that follows a name |
| The sandbox is set up by a separate helper process with an empty environment | The key and the caller's secrets are then not in its memory |
| `clone3` reports "not supported" | A filter cannot see its options. Programs fall back to `clone` |
| The escape and fail-closed tests run inside the `build-linux` jobs | Each needs an installed copy, which those jobs already make |

---

## 6. Check it yourself

On an Ubuntu machine where you have `sudo`:

```sh
git fetch && git switch m3-linux-sandbox && git pull
make && sudo make install
stanch selfcheck
STANCH=/usr/local/bin/stanch NEED_SANDBOX=1 tests/integration/test_linux.sh
```

This would also be the first test outside GitHub's machines.

---

## 7. Decisions

All four were approved on 2026-12-25. For R13 you chose the stricter option: the receipt is withheld, with a non-zero exit code and a clear message. That is built and tested, in `selfcheck` as well.

| ID | Decision | My recommendation |
|---|---|---|
| **R12** | Approve Milestone 3 | Approve, once CI is green on the last commit |
| **R13** | Accept that Linux renames protected names created deep in the workspace after the run, instead of refusing them | Accept for now. A stricter option is to withhold the receipt whenever this happens, so a merge gate would stop that run |
| **R14** | Move `main` forward to this branch, once `ci-ok` is green | Approve, as for Milestone 2 |
| **R15** | Start Milestone 4 (host allowlist and `stanch mcp`) on a new branch | Approve after R12 |
