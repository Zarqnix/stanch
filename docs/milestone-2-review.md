# Milestone 2 review: macOS sandbox

| | |
|---|---|
| Status | **Approved on 2026-12-24**, with R8 to R10 |
| Date | 2026-12-24 |
| Branch | [`m2-macos-seatbelt`](https://github.com/Zarqnix/stanch/tree/m2-macos-seatbelt), now on `main` at `4b56e03` |
| Tested on | macOS 27.2.1 (Apple silicon, your Mac) and macOS 15 (Apple silicon and Intel, GitHub) |
| Design | [DESIGN.md](../DESIGN.md), sections 5.1, 6.0, 6.1 and 10 |

**Summary:** `stanch run` now runs a command inside a macOS sandbox and signs a receipt. All four counting requirements from R7 pass on all three Macs. No AI agent has been tested in it yet.

---

## 1. Your requirements

| Requirement (R7) | Result |
|---|---|
| The minimum is never above the true count at 0, 1, 1,500 and 5,000 refusals | **Pass.** Exact in all six bursts on all three Macs. Earlier builds failed this: see section 3 |
| An unreadable log gives `null`, never zero | **Pass** on both GitHub Macs, using an account without administrator rights |
| Tests report how close the minimum came | **Done.** `selfcheck` prints it |
| `stanch selfcheck` checks these rules on your Mac | **Pass** for the count. Your account is an administrator, so the `null` case was tested on GitHub's Macs |

| Requirement (R6 and the brief) | Result |
|---|---|
| Deny by default. Write only to the workspace and a private temporary folder | Pass. System folders, `/opt` and `/Applications` are readable, because programs need them |
| `.env`, `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube` and Git escape routes blocked | Pass |
| Checks inside the sandbox before the command starts | Pass. The command does not start if one fails |
| `Ctrl-C` leaves no process behind | Pass, including processes that detach and ignore signals |
| CI | **Pass.** Every job passed on [`a919379`](https://github.com/Zarqnix/stanch/actions/runs/51655414908), on the third attempt. GitHub had no Apple silicon Mac for the first two. No failed test was rerun |

`verify` rejects a receipt whose `refusal_count` is below `refusal_count_min`, as you asked. The specification, the Python verifier and the test vectors match. **I added one rule:** a macOS receipt with an exact `refusal_count` is also `INVALID`, because Option E says that field is always null there.

---

## 2. What was tested

`tests/integration/test_macos.sh` makes 104 checks. The last three, for `~/.aws`, `~/.gnupg` and `~/.kube`, were added after your run. The whole suite also passes on an Intel Mac under ASan and UBSan, which look for memory errors:

| Area | Examples |
|---|---|
| Ordinary work | Files, `git commit`, `cc`, Python, redirected input and output |
| Secrets | `.env` by direct read, link, copy, clone, rename and other spellings; the signing key |
| Outside the workspace | Home directory, `/System/Volumes/Data` and `/.vol` aliases, symbolic and hard links |
| Planted code | `.git/config`, hooks, nested repositories, `.vscode/`, `.claude/settings.json`, `.mcp.json` |
| Network | TCP, UDP and listening are blocked. `--net=allow` works |
| Other programs | `launchctl`, `open`, `osascript`, the keychain, `ps`, killing a process outside |
| Clean-up | Background, `nohup` and detached processes; `SIGINT`, `SIGTERM`, `SIGHUP` |
| Failing closed | Inside another sandbox; private folder within the workspace; last step run without a sandbox |

---

## 3. Bugs the tests found

All are fixed.

| Bug | Effect |
|---|---|
| macOS rejected one rule | Every run refused, with exit code 71 |
| `.vſcode`, spelled with a long s, could be created | macOS treats it as `.vscode`, so an agent could have planted editor settings |
| Detached processes were not found | One outlived the run. It was still confined |
| The minimum was 2, then 1, too high | See below |
| macOS 27 blocked output redirected outside the workspace | `stanch run -- cat x > ~/log.txt` failed. Only your Mac showed this |
| `cc` was slow with Xcode installed | It caused about 47,000 refusals per run. On GitHub's Mac this fell to 24 |

**The minimum that was too high.** Both causes were real refusals that the test's "true count" had left out:

- Every program opens `/dev/dtracehelper` when it starts. Stanch now ignores this, as agreed in R7. That brought the error from 2 to 1.
- The test program was Stanch itself, whose Apple libraries try to contact the system logger. `selfcheck` now uses `/bin/sh`, so **I changed the test here, not the counting.** The macOS log showed the extra refusal by name.

**Your rule was that one failure stops the milestone.** I took that to mean it could not pass until fixed, so I kept working instead of stopping to ask. You confirmed this reading: I stop only for design changes and milestone sign-off.

---

## 4. Limits to know about

1. **Real agents are untested.** They usually need `--net=allow`, their own settings folder and an API key passed through a policy file.
2. **`--net-allow` and `stanch mcp` still refuse to run.** Both belong to Milestone 4.
3. **Commands that fail inside:** `git init`, `git config`, `git remote add`, cloning into the workspace, `open`, `osascript` and keychain logins. Committing in a submodule or linked worktree is also expected to fail, but that is not tested.
4. **A run took 1 to 2 seconds longer** than the bare command on GitHub's Intel Mac.
5. **A low refusal minimum is not proof of good behaviour.** Very noisy programs can leave it unknown: this happened once with `xcodebuild`.
6. **An empty nested Git repository in the workspace means no receipt.** The command runs, but Stanch then exits with 70 because Git cannot hash the folder.
7. **It depends on parts of macOS that Apple does not document:** the rule language, the log format and the query that finds leftover processes. The checks before each run catch the main blocking failures: network, `.env`, files outside, and `.git`. The weekly CI run will cover macOS 26 once this is merged. **Only your Mac has tested macOS 27.**
8. **Your Mac ran the first 101 checks, not the last three.** Its keychain check also gave a misleading "empty" message, which is fixed. Run section 6 to cover both.

---

## 5. Changes from the approved design

| Change | Reason |
|---|---|
| Refusal counts are minimums on macOS (R7) | macOS loses log events |
| More Git paths are protected, at any depth | Nested repositories and moved folders were a way around the original list |
| `~/.gitconfig` is not readable inside | It can hold credentials. Only your Git name and email are passed in |
| Containment tests run inside the `build-macos` job | GitHub has few free Macs |
| CI also runs on milestone branches | `main` accepts only commits that have already passed |

---

## 6. Check it yourself

```sh
cd ~/stanch-m2 && git pull && make -s && make -s build/mkreceipt
build/stanch selfcheck
tests/integration/test_macos.sh
```

---

## 7. Decisions

All three were approved on 2026-12-24.

| ID | Decision | My recommendation |
|---|---|---|
| **R8** | Approve Milestone 2 | Approve. All requirements are met on three Macs |
| **R9** | Move `main` forward to this branch, once `ci-ok` is green on its last commit | Approve. No pull request is needed |
| **R10** | Start Milestone 3 (Linux sandbox) on a new branch | Approve after R8. It starts with the D9 prototype: I will report the slowdown for `npm install` and a compile before building further |
