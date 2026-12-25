# Milestone 3: refusal counting on Linux (D9)

| | |
|---|---|
| Status | **Option B approved on 2026-12-25** (R11) |
| Date | 2026-12-24 |
| Scope | The counting prototype only. The rest of the Linux sandbox has not been started |
| Branch | [`m3-linux-sandbox`](https://github.com/Zarqnix/stanch/tree/m3-linux-sandbox), in `prototypes/m3-counting/` at commit `ee4e227` (since removed) |
| Measured on | GitHub's Ubuntu 24.04 machines, x86_64 and arm64, 4 processors each |

**Summary:** the approved method (`seccomp` + `ptrace`) counts exactly, but it does not reliably stay within the 25% budget, and it stops debuggers and leak checkers from working. I recommend making it opt-in.

---

## 1. Is it exact? Yes

| Check | Result |
|---|---|
| 0, 1, 1,500 and 5,000 refusals | Exact every time |
| Threads, parallel processes, 1,500 tiny processes, constant signals, stop and continue, `exec` from a thread | Exact every time |
| All of the above, 3,120 runs on two processor types | **0 wrong** |
| Five real programs compared with `strace`, an independent tool | Same number every time |

- **When a process is killed halfway**, the tracer can be ahead of the program's own tally by up to one per thread. The tracer is right: the refusal happened, but the program died before noting it.
- **One bug was found and fixed.** A signal at the wrong moment made 9 of 60 runs wrong. With the fix, 0 of 60 were.

---

## 2. Is it within the budget? Not reliably

Added wall-clock time, compared with the same sandbox without counting. Two numbers are two separate rounds, often on different processor models.

| Task | x86_64 | arm64 |
|---|---|---|
| `npm install`, cached, no network (423 packages) | **31%, 25%** | 19%, 20% |
| `npm install`, with downloads | 23% | 16% |
| Compile Git (about 40 seconds) | 17%, 17% | 24%, 23% |
| Compile Stanch (under 1 second) | 13%, 11% | **32%, 32%** |
| `configure` script (many tiny programs) | **33%, 30%** | 24%, **26%** |

I tried one cheaper version, in which the counter polls briefly instead of sleeping. It is just as exact, but it moves the problem instead of removing it:

| Task, with polling | x86_64 | arm64 |
|---|---|---|
| `npm install`, cached, no network | 20% | 16% |
| Compile Git | 21% | **27%** |
| Compile Stanch | 17% | **30%** |
| `configure` script | 16% | 17% |

- **Why:** every file the program opens or creates pauses it twice. `npm install` does this about 56,000 times, and compiling Git about 530,000 times.
- **Looking up file details is not counted.** Including it raised the cost to between 31% and 128%.
- **The sandbox itself costs about 1% or less** in all but one noisy test. The prototype uses only Landlock and `seccomp`. I will measure again when the rest exists.

---

## 3. What else it breaks

Linux allows a process only one tracer, and Stanch would be it.

| Tool inside the sandbox | Without counting | With counting |
|---|---|---|
| `gdb`, `strace` | Work | **Fail** |
| Programs built with AddressSanitizer's leak check | Work | **Fail, even when there is no leak** |

The design already said debuggers would fail. The leak check is new, and it affects ordinary test suites: Stanch's own tests use it.

---

## 4. Newer kernels do not solve it

You suggested recording `null` on kernels before Landlock ABI 7, which assumes that newer ones can count for us. I tested kernel 7.0 on GitHub's Ubuntu 26.04 machine:

- **By default, nothing is recorded**, not even for root, because auditing is off.
- **Only root can switch it on.** After I did, the kernel dropped 19,502 log messages during the 5,000-refusal test, and I found no usable total.

So this would mean `null` on every kernel for an ordinary account.

---

## 5. Options

| | A. Always count | **B. Opt-in (recommended)** | C. Never count |
|---|---|---|---|
| Default receipt on Linux | Exact number | `null` | `null` |
| With `--count-refusals` | Not needed | Exact number | Not available |
| Added time by default | 11% to 33% | None | None |
| Debuggers and leak checks | Fail | Work, unless counting is on | Work |
| Protection | Same | Same | Same |

**Why B**

1. **Protection does not depend on it.** The kernel refuses the same things whether or not anyone counts.
2. **The number is for information.** Ordinary tools cause refusals too, so the merge gate was never meant to fail on it. Node alone causes three in every `npm install`.
3. **Everyone would pay for it.** The people who need an exact number, such as security reviewers, can ask for it.
4. **`null` is honest.** The receipt says "not counted", never "zero".

**A change from what I told you earlier.** I expected to suggest a free minimum by default, from calls Stanch blocks outright. I no longer recommend it. It would leave out file refusals, so an agent that tried to read `.env` 5,000 times could show "at least 0".

**What B needs:** a `--count-refusals` option, and a line in the documentation. The receipt format does not change. On macOS nothing changes: the minimum stays on by default. A whole run there takes 1 to 2 seconds longer; that was measured on short commands.

---

## 6. Limits of these numbers

- They come from virtual machines. Physical computers may be faster or slower at this, and I have not measured one.
- `npm install` ran with `--ignore-scripts`.
- GitHub assigns different processors to different jobs. Percentages compare runs on the same machine, but rows can come from different ones.

---

## 7. Decision for you

| ID | Decision | My recommendation |
|---|---|---|
| **R11** | How should Linux count refusals: always (A), opt-in (B) or never (C)? | **B** |

After your answer I will build the rest of Milestone 3: namespaces, Landlock, `seccomp`, the AppArmor profile, the exit-71 checks and the escape tests. I will then stop for your review before Milestone 4.
