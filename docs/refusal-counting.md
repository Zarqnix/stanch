# Counting refused operations

A receipt has two numbers for operations that the sandbox refused: `refusal_count` and `refusal_count_min`. This document explains what they mean, why the two systems differ, and which measurements led to that.

**Counting never affects protection.** The kernel refuses the same operations whether or not anyone counts them.

| | macOS | Linux by default | Linux with `--count-refusals` |
|---|---|---|---|
| `refusal_count` | null | null | The number counted |
| `refusal_count_min` | At least this many, or null | null | The same number |

**Null means "not known", never zero.** Ordinary tools cause refusals too: Node.js alone causes three in every `npm install`. A merge gate should therefore not fail on the number.

## macOS: a minimum

Seatbelt reports refusals to the system log. Without root, that log is the only source, and it is not complete.

**How it was tested.** A small program caused a known number of refusals and reported how many calls really failed. That number was compared with the live log (`log stream`) and the saved log (`log show`), in 92 tests on three Macs.

**What the log does**

1. It stores repeats of one refusal as a single line with a number, so repeats count well.
2. It holds back the latest report until another refusal happens. A few harmless "marker" refusals at the end release it.
3. The live and the saved log each lose or delay events. Which one does better depends on the Mac.
4. It usually records that it lost events, but not always.

**An exact count cannot be trusted.** Even with a strict rule (all markers arrive, both logs agree, no loss recorded), one of the 92 tests gave a wrong number: 1,493 instead of 1,500.

**A minimum can.** Stanch takes the higher number of the two logs:

| Mac | Tests | Equal to the true number | Below it | Above it |
|---|---|---|---|---|
| Intel, macOS 15.8.3 (GitHub) | 40 | 26 | 14 | **0** |
| Apple silicon, macOS 15.8.3 (GitHub) | 40 | 23 | 17 | **0** |
| MacBook Air, macOS 27.2.1 | 12 | 11 | 1 | **0** |

The minimum can be far below the truth. The lowest results for 5,000 refusals were 4,999 for the same file, 2,814 for different files, and 2,429 from two processes. **A low minimum is no evidence that few operations were refused.**

**A fault that these tests missed.** They ran one command at a time. On a busy Mac, the saved log can return an event twice, and early versions counted both: 18 of 61 self-checks failed, with counts of up to twice the truth. Since 0.1.0-rc.2, each event counts once, and CI runs four self-checks at the same time.

**When the minimum is null.** A log that shows no marker is not trusted. An account without administrator rights cannot read the log at all.

"Never above the true number" is supported by tests, not by a statement from Apple. `stanch selfcheck` tests it on your own Mac.

**Alternatives that were ruled out:** counting inside the confined process, which the process could fake, and Apple's Endpoint Security, which needs root and a special permission from Apple.

## Linux: a count, if you ask for it

Linux tells nobody without root what it refused. With `--count-refusals`, Stanch follows the command's system calls with seccomp and `ptrace`, and counts those that were refused.

**It counts what it follows correctly.** In 3,120 runs on two processor types there was no wrong number: with 0, 1, 1,500 and 5,000 refusals, threads, parallel processes, 1,500 tiny processes and constant signals. For five real programs, `strace` gave the same numbers. The list of calls that Stanch follows is in `src/sandbox/linux_seccomp.c`. Nobody can promise that it is complete, so the number is not called exact.

**It costs time.** Each call that opens or creates a file pauses the program twice. `npm install` does this about 56,000 times, and compiling Git about 530,000 times. The table shows the time added, in two rounds where there are two numbers:

| Task | x86_64 | arm64 |
|---|---|---|
| `npm install` (423 packages), cached, no network | 31%, 25% | 19%, 20% |
| `npm install` with downloads | 23% | 16% |
| Compile Git (about 40 seconds) | 17%, 17% | 24%, 23% |
| Compile Stanch (under 1 second) | 13%, 11% | 32%, 32% |
| `configure` script (many tiny programs) | 33%, 30% | 24%, 26% |

Following calls that only look up a file's details would raise this to between 31% and 128%, so they are not counted. Polling instead of sleeping moved the cost to other tasks and did not remove it.

**It stops debuggers.** Linux allows one tracer for each process. `gdb`, `strace` and AddressSanitizer's leak check therefore fail while counting is on.

**Newer kernels do not solve it.** Kernel 7.0 can report what Landlock refuses, but only root can switch that on. In a test with 5,000 refusals, it then dropped 19,502 log messages and gave no usable total.

**Why there is no free partial count.** Stanch could count, at no cost, only the calls that it blocks outright. That would leave out refused files, and a command that tried to read `.env` 5,000 times could show "at least 0". Stanch never signs such a number.

## Limits of the measurements

- They come mostly from virtual machines. Physical computers can be faster or slower at this.
- `npm install` ran with `--ignore-scripts`.
- GitHub gives different processors to different jobs. Each percentage compares runs on the same machine, but two rows can come from different ones.
- They were made with prototypes in December 2026, before the sandbox was complete.
