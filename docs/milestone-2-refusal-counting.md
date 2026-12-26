# Milestone 2 review: refusal counting on macOS

| | |
|---|---|
| Status | **R7 approved on 2026-12-24** (Option E) |
| Date | 2026-12-24 |
| Branch | `m2-macos-seatbelt`, commits `7901922` to `02b549e` |
| Scope | The refusal-counting prototype only |
| Tested on | macOS 27.2.1 (MacBook Air, Apple silicon); macOS 15.8.3 (GitHub, Intel and Apple silicon) |
| Not tested | macOS 14 and 26: GitHub supplied no machine |

> **Correction, 2026-12-26.** The claim that the number is never above the true one held only for one command at a time. With several at once, macOS returned some events twice and Stanch counted both. Fixed in `0.1.0-rc.2`: see [milestone-5-review.md](milestone-5-review.md), section 6.

**Summary:** the macOS log cannot give a dependable exact count. It drops events in fast bursts, and once it did so without any warning. In the final tests, the number found was never higher than the true number. Stanch can therefore sign an honest **minimum**: "at least N refusals".

This affects counting only. Every attempt the test program expected to be refused was refused.

---

## 1. Your requirements

| Requirement | Result |
|---|---|
| Works without root, admin account | **Yes**, on both macOS versions |
| Works without root, standard account | **No.** macOS blocks access to the log (tested on 15.8.3) |
| Exact count for 1,500 and 5,000 bursts | **Not dependable.** Repeats of one refusal are nearly always exact; different refusals often are not |
| Never sign a wrong number | **Not met by an exact count.** One wrong result in 92 tests. A minimum meets it in every test so far |

---

## 2. How it was tested

A small program triggers a known number of refusals and reports how many calls really failed. That is the true count. It is compared with two sources:

- **Live log:** events as they happen (`log stream`).
- **Saved log:** events read back afterwards (`log show`).

Each run has a random tag, so refusals from other programs are not counted.

**What we learned about the log**

1. macOS stores repeats of one refusal as a single line with a number. This is why repeats count well.
2. It holds back the most recent report until another refusal happens. Three harmless "marker" refusals at the end release it.
3. The live and saved logs each lose or delay events, and which one does better depends on the Mac.
4. macOS usually records that it lost events, **but not always**.

---

## 3. Results

### The exact-or-`null` rule

A number is accepted only if all markers arrive, the saved log contains every live event, and macOS recorded no loss. Otherwise the result is `null`.

| Mac | Tests | Exact | `null` | Wrong |
|---|---|---|---|---|
| GitHub, Intel, macOS 15.8.3 | 40 | 18 | 22 | 0 |
| GitHub, Apple silicon, macOS 15.8.3 | 40 | 14 | 25 | **1** |
| Your Mac, macOS 27.2.1 (stricter version, which checks twice) | 12 | 3 | 9 | 0 |

**The wrong result:** 1,500 refusals happened and the saved log showed 1,493. All markers were present and no loss was recorded, so Stanch would have signed 1,493.

### The minimum: the higher of the two logs

These are the same 92 tests.

| Mac | Tests | Equal to the true count | Below it | Above it |
|---|---|---|---|---|
| GitHub, Intel | 40 | 26 | 14 | **0** |
| GitHub, Apple silicon | 40 | 23 | 17 | **0** |
| Your Mac | 12 | 11 | 1 | **0** |

By type of burst:

| Burst | GitHub: equal to the true count | GitHub: lowest result | Your Mac: equal | Your Mac: lowest |
|---|---|---|---|---|
| One refusal | 6 of 10 | 0 | 2 of 2 | 1 |
| Same file, 1,500 times | 10 of 10 | 1,500 | 2 of 2 | 1,500 |
| Same file, 5,000 times | 8 of 10 | 4,999 | Not in this test | – |
| 300 different files | Not in this test | – | 2 of 2 | 300 |
| 1,500 different files | 7 of 10 | 1,315 | 3 of 4 | 1,384 |
| 5,000 different files | 6 of 10 | 2,814 | 2 of 2 | 5,000 |
| 5,000 mixed operations | 6 of 10 | 2,943 | Not in this test | – |
| 5,000 from 2 processes | 3 of 10 | 2,429 | Not in this test | – |
| 5,000 from 8 processes | 3 of 10 | 2,430 | Not in this test | – |

The four zeros for "one refusal" came from runs where no marker arrived either. Stanch can recognise that and record "unknown" instead of zero.

---

## 4. Options

| Option | macOS receipt | Advantage | Drawback |
|---|---|---|---|
| **E. Signed minimum** (recommended) | `refusal_count: null` plus "at least N" | Missing log events cannot make it false | Not an exact count; adds a receipt field |
| **A2. Stricter exact-or-`null`** | A number, or `null` | No new field | Can still sign a wrong number; `null` in 9 of 12 tests on your Mac |
| **D. No count** | Always `null` | Simplest | Loses useful information |

Two alternatives were ruled out:

- **Counting inside the agent's process:** the agent could fake or avoid it.
- **Apple's Endpoint Security:** needs root and Apple's special permission, which conflicts with your no-root and free-services rules.

---

## 5. What Option E would change

**Receipt format.** One new field, always present:

| Field | macOS | Linux |
|---|---|---|
| `refusal_count` | Always `null` | Exact number, if the Milestone 3 prototype delivers one |
| `refusal_count_min` (new) | At least this many, or `null` if the log cannot be read or no marker arrives | Same as `refusal_count` |

This is easiest now, because nothing has been released. Receipts made by the current test tools would become invalid and be regenerated.

**New Milestone 2 pass requirements**, replacing "exact on 1,500 and 5,000 bursts":

1. The minimum is **never above** the true count, at 0, 1, 1,500 and 5,000 refusals. One failure stops the milestone.
2. An unreadable log or missing markers gives `null`, never zero.
3. Tests report how close the minimum came, without failing on it.
4. `stanch selfcheck` checks rules 1 and 2 on the user's own Mac.

**Limits to document**

- A low number does not prove that little was refused, so a merge gate should not rely on it.
- Standard accounts get no count. They are otherwise expected to work, which Milestone 2 must test.
- "Never above" is supported by tests, not by a promise from Apple. It must be tested again on new macOS versions.
- macOS adds one refusal of its own at program start (`/dev/dtracehelper`). The tests exclude it. The sandbox should allow or ignore it.

---

## 6. Decision

| ID | Question | Recommendation |
|---|---|---|
| **R7** | Adopt Option E for Milestone 2, with the field and pass requirements in section 5? | **Approved**, with one addition: `stanch verify` rejects a receipt whose `refusal_count` is below its `refusal_count_min` |

The remaining Milestone 2 work is the receipt field, the Seatbelt profile, canary checks, signal and process cleanup, `stanch run` on macOS, `stanch selfcheck`, and CI. I will tell you when a build is ready for your Mac, and stop for approval before Milestone 3.

---

## 7. Status of the earlier decisions

| ID | Status |
|---|---|
| **R4** Code scanning alerts | Done. One is fixed (`30d0507`) and one dismissed with the input-cap explanation |
| **R5** Protect `main` | Done. Requires `ci-ok`; blocks force-pushes and deletion. It also applies to admins, so changes to `main` will normally need a pull request |
| **R6** Start Milestone 2 | Started with this prototype |

**CI on `main` is not green yet.** For `30d0507`, one job (`receipts-cross-verify` on macOS 15) is waiting for a GitHub Mac, followed by the final `ci-ok`. Every job that has run has passed. `862d64f` never got a complete pass; I stopped retrying it because `30d0507` includes it.

A further GitHub run of the stricter rule is also waiting for Macs. Its result would not change the recommendation.

---

## 8. Run the test yourself

It takes two to four minutes, needs no root, and exits with an error if a wrong count is accepted:

```sh
cd ~/stanch-m2 && git pull
git checkout 40e9e67   # the prototype has since been removed
cc -std=c11 -D_DARWIN_C_SOURCE -O2 -o burst prototypes/m2-refusals/burst.c
python3 prototypes/m2-refusals/diagnose.py ./burst out
```
