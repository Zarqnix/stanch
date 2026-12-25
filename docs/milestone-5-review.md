# Milestone 5 review: release preparation

| | |
|---|---|
| Status | **Ready for your review.** Everything that needs no outside action is built. The rest waits for your approval |
| Date | 2026-12-25 |
| Branch | [`m5-release`](https://github.com/Zarqnix/stanch/tree/m5-release), not merged into `main` |
| Outside actions so far | **None.** No new repository, no tag, no release |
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

## 6. Decisions for you

| ID | Decision | My recommendation |
|---|---|---|
| **R21** | Approve this preparation, and move `main` forward to this branch once `ci-ok` is green | Approve |
| **R22** | Create two **public** repositories, `Zarqnix/stanch-action` and `Zarqnix/homebrew-tap`, and put the prepared files there | Approve `stanch-action` now. `homebrew-tap` is of no use before the first release, so it can wait for R24 |
| **R23** | Set up the approval gate: a "release" environment with a required reviewer, and a rule that nobody can move or delete `v*` tags | Approve, and **name the GitHub account that approves releases.** I work through `zarqnix-admin`. If that account is also the approver, only my promise separates me from publishing. An account that I have no access to is a real gate |
| **R24** | Publish a first pre-release, `v0.1.0-rc.1`, after R21 and R23 | Approve as a trial. You would still have to approve the publishing step on GitHub. If it goes well, I will ask separately about `v0.1.0` |
| **R25** | Should `--count-refusals` also count look-ups? | No. Keep it documented as a limit. The count is for information, and the cost would more than double |
