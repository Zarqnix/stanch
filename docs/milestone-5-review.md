# Milestone 5 review: release preparation

| | |
|---|---|
| Status | **Approved on 2026-12-25** (R21 to R25), up to a first pre-release. See section 6 |
| Date | 2026-12-25 |
| Branch | [`m5-release`](https://github.com/Zarqnix/stanch/tree/m5-release), not merged into `main` |
| Outside actions when this was written | **None.** Section 6 lists what was approved afterwards |
| Design | [DESIGN.md](../DESIGN.md), section 9 |
| CI | [Runs for this branch](https://github.com/Zarqnix/stanch/actions?query=branch%3Am5-release). I ask for approval only when every job has passed on its last commit |

**Summary:** the release workflow, the merge-gate action, the Homebrew formula and the release notes are written. The release has been rehearsed up to the point where it would publish. Milestone 5 is finished only after a trial pre-release, which needs the approvals in section 6.

---

## 1. What is ready

| Piece | State |
|---|---|
| Release workflow | Rehearsed on every push to this branch. Attesting and publishing run only for a tag, so **those two steps are untested** |
| Release archives | Four: Linux and macOS, each for x86_64 and arm64 |
| `Zarqnix/stanch-action` | Files in `packaging/stanch-action/`, with 12 passing tests. It pins no release yet, and refuses to run until it does |
| `Zarqnix/homebrew-tap` | Formula in `packaging/homebrew/`, for macOS only. It cannot be tested before a release exists |
| Release notes | `CHANGELOG.md`, marked "not released" |

---

## 2. What the rehearsal proved

| Step | Result |
|---|---|
| Each archive built twice, on separate machines | **Byte-identical**, all four |
| The real archives installed on machines that never saw the source, then `selfcheck` | Passed on Ubuntu 22.04 and 24.04 (x86_64, arm64) and macOS 15 (Intel, Apple silicon) |
| Ubuntu 22.04's original 5.15 kernel, booted in a virtual machine | **Refused with exit 71**, no command run and no receipt. Until now this was only simulated |
| Release checks, tried with a stand-in | A tag is refused if the version, the change list or `ci-ok` does not match, or if nobody would have to approve |

---

## 3. Mistakes and gaps found on the way

All are fixed.

1. **The nightly checks had never run.** GitHub rejected the whole workflow at its only scheduled start, because it used one action (OpenSSF Scorecard) that this repository does not allow. The Milestone 4 review said the nightly checks repeat the sandbox suites. That was not true at the time. I removed the action, `lint` now refuses any other, and I started the workflow by hand: the suites passed five times in a row on both Linux machine types.
2. **A release could have been published with nobody approving it.** GitHub creates a missing "release" environment by itself, without an approver. A tag is now refused unless a required reviewer is set.
3. **A built archive was committed by mistake** and reached `main`. It was removed in `515c89b`, and `lint` now refuses built files. It remains in the Git history.

---

## 4. New systems

The nightly workflow also tries the newest systems. This was its first run.

| System | Result |
|---|---|
| macOS 26 (Apple silicon) | `selfcheck` and every suite passed |
| Ubuntu 26.04 | `selfcheck` passed, and so did every containment check. **One counting test failed:** see below |

**The counting limit that this exposed.** `--count-refusals` does not count looking up a file's details, which is documented. On Ubuntu 26.04, `cat ~/.ssh/id` was refused but not counted. The likely reason is that its version of `cat` looks the file up first and gives up there. **So a blocked attempt to read `~/.ssh` can be missing from the count.** Protection is not affected. Counting look-ups as well raised the cost to between 31% and 128% in the Milestone 3 tests. This is decision R25.

---

## 5. Limits to know about

1. **Publishing itself is untested.** Only a real tag can test it, which is why I recommend a pre-release first.
2. **The macOS binaries are not notarized by Apple,** because that needs a paid membership. Homebrew and `curl` downloads are expected to work. A file downloaded with a browser will be blocked by macOS.
3. **Still untested:** any AI agent, any real MCP server, and any Linux desktop or server installation. The release notes say so.
4. **The action and the formula are updated by hand** after each release, through pull requests. Doing it automatically would need a stored credential.

---

## 6. Decisions

| ID | Decision | Result |
|---|---|---|
| **R21** | Approve this preparation, and move `main` forward | Approved. `main` moved to `6db9697` |
| **R22** | Create `Zarqnix/stanch-action` and `Zarqnix/homebrew-tap` | [`stanch-action`](https://github.com/Zarqnix/stanch-action) created. `homebrew-tap` waits until `v0.1.0` |
| **R23** | Set up the approval gate and protect `v*` tags | Done. The required reviewer is `zarqnix-admin`. Nobody can move or delete a `v*` tag |
| **R24** | Publish a first pre-release, `v0.1.0-rc.1` | Approved, as a trial of signing, attesting and publishing |
| **R25** | Should `--count-refusals` also count look-ups? | No. It stays a documented limit |

**After the first tag**

| ID | Decision | Result |
|---|---|---|
| **R33** | Publish `v0.1.0-rc.1`? | **Rejected.** Before approval, a way out of the sandbox was found: Stanch could run a `git` that a command had planted on `PATH`. The code scanner had shown an alert at that place since 24 December, and I had not read it. The tag stays, unpublished |
| **R34** | Which Git may Stanch run? | Only one from a system folder, and only system folders on its `PATH`. Details in DESIGN.md, section 5.4 |
| **R35** | Refuse a release while the code scanner has an open alert? | Yes. The release workflow checks this first |
| **R36** | Turn on secret scanning, push blocking and Dependabot alerts? | Yes. Done |
| **R37** | Release `v0.1.0-rc.2` in the same way? | Approved, once `ci-ok` is green |

**After `v0.1.0-rc.2`**

| ID | Decision | Result |
|---|---|---|
| **R38** | Publish `v0.1.0-rc.2`? | Approved and published on 2026-12-26 |
| **R39** | Three Dependabot alerts in a package that only the tests use | Closed as not used |
| **R40** | Update the Ubuntu 24.04 server and test it again | Done, all suites passed |
| **R41** | Clients kill `stanch mcp` before it can write its receipt | A second process writes it, for at most 5 seconds. Found with Claude Code: 0 of 15 receipts on macOS before |
| **R42** | Release that as `v0.1.0-rc.3` first? | Approved |
| **R43** | Publish `v0.1.0-rc.3`? | Approved and published on 2026-12-26 |
| **R44** | Update the Ubuntu 24.04 server and test it again | Done, all suites passed |
| **R45** | When to release `v0.1.0`? | After about a week of nightly checks and real use of `rc.3`, if nothing serious turns up |
| **R46** | How does the signed tag reach GitHub? | The founder signs it on their own computer and sends its text. It is checked, then pushed |
| **R47** | Try the founder's new signing key before the release? | Yes, with a harmless tag that is deleted again |
| **R48** | What stops `v0.1.0`? | Any way out of the sandbox, false receipt, hang or unexplained nightly failure, or fewer than five nightly runs. After a fix: `rc.4` and at least three more days |
| **R49** | Announce `v0.1.0`? | Not yet |
| **R50** | What happens to `rc.2` and `rc.3`? | They stay, marked as replaced |
| **R51** | Review the security-critical code once more? | Done on 2026-12-27, by three reviewers with fresh eyes. They found the faults that `v0.1.0-rc.4` fixes |
| **R53 to R56** | How to fix them | See DESIGN.md, section 11 |
| **R57** | Release the fixes as `v0.1.0-rc.4`? | Approved. `v0.1.0` follows after at least three more days |
| **R58** | Refuse a policy file that a command could change for the next run? | Approved. While testing it, a second way turned up: moving a folder that holds a `stanch.toml`. So inside a repository only the one at the top is accepted |

**Found while preparing `v0.1.0-rc.2`:** macOS receipts broke the R7 rule that the minimum is never above the true number. On busy Macs, 18 of 61 self-checks of the normal build failed, with counts up to twice the truth. The Milestone 2 tests had only ever run one command at a time. The cause was the saved log, which returned some events twice.

**A note on R23.** I had recommended an approver whose account I cannot use. The reviewer is the account that I also work through, so the approval is a deliberate pause. It relies on me leaving that step to you.
