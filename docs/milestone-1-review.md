# Milestone 1 review: core and crypto

| | |
|---|---|
| Status | **Approved on 2026-12-24.** R2 to R6 were approved the same day. See section 8 |
| Date | 2026-12-24 |
| Repository | [Zarqnix/stanch](https://github.com/Zarqnix/stanch), public |
| Commits | `e6deb01` to `862d64f` (five commits on `main`) |
| Size | About 3,500 lines of C in `src/`, 1,550 lines of tests |
| Tested on | Ubuntu 22.04 and 24.04 (x86_64, arm64); macOS 15 (Apple silicon, Intel) |
| Design | [DESIGN.md](../DESIGN.md), approved with D1–D12 |

**Summary:** receipts can be signed, verified, chained and matched to code, and hosted CI has passed in full on Linux and macOS. There is no sandbox yet, so `stanch run` and `stanch mcp` always refuse with exit code 71. Milestone 2 has not been started.

---

## 1. What was delivered

| Requirement | Status | Where |
|---|---|---|
| Build system | Done | `Makefile` |
| CLI parser | Done | `src/cli.c` |
| RFC 8785 canonicalizer | Done, for the integer-only JSON that receipts use | `src/jcs.c`, `src/json.c` |
| ECDSA P-256 sign and verify | Done on Linux and macOS | `src/crypto/` |
| Hash chaining | Done | `src/chain.c` |
| Git diff hashing | Done | `src/gitstate.c` |
| `make ci` | Passes in about 1 minute | `tools/ci.sh` |
| Pull request CI | Done. Passed in full on `f1ad176`; see section 4 for the latest commit | `.github/workflows/` |
| Policy file and `policy_hash` | Done, but rules are not enforced yet | `src/policy.c`, `src/toml.c` |
| Receipt specification for other verifiers | Done | [receipt-spec.md](receipt-spec.md) |

### What each command does today

| Command | Behaviour |
|---|---|
| `stanch verify` | Works fully, including `--repo`, `--base` and `--chain-root` |
| `stanch run`, `stanch mcp` | Check the request, then refuse with exit 71. The command is never started |
| `stanch selfcheck` | Refuses with exit 71 |
| `stanch --version` | Works, and says that the build has no sandbox |

---

## 2. How the main parts work

**Verifying a receipt** (`src/receipt.c:258`). Checks run in this order: size and syntax, schema and sandbox name, canonical form, public key, `key_id`, signature. The file must be exactly the canonical bytes, so even an added space makes it `INVALID`.

**Signatures** (`src/crypto/ecdsa.c:70`). Every ECDSA signature has a second, mirrored form that is also mathematically valid. Stanch accepts only one of the two, so a receipt has exactly one valid signature encoding.

**Matching code to a receipt** (`src/cmd_verify.c:63`). Stanch recomputes the hash of all changes since the run started and compares it with the receipt. With `--base`, it also confirms that every earlier commit in the branch is covered by a receipt in the chain (`src/cmd_verify.c:19`).

**Protection against Git tricks** (`src/gitstate.c:24` and `:354`). User settings, replacement refs, hooks and `fsmonitor` cannot change the hash or run programs while it is computed. The receipt paths are outside the hash, so they are checked to contain nothing but receipts.

**Signing key** (`src/crypto/keystore.c:81`). The key is created on first use with mode `0600` in a `0700` directory. Looser permissions and symbolic links are refused.

---

## 3. Test evidence

`make ci` runs eight checks: GCC tests, Clang tests, sanitizers, fuzzing, clang-tidy, the GCC analyzer, coverage and lint. All pass.

| Area | Result |
|---|---|
| Unit tests | About 2,060 checks, 0 failed |
| Integration tests | 93 checks, 0 failed |
| Tampering | Every other value of every byte in a test receipt was rejected, as were single-byte insertions and deletions |
| Second implementation | Stanch and an independent Python verifier accept each other's receipts and reject the same invalid ones |
| ASan and UBSan | Clean on the full suite |
| Fuzzing | Three fuzzers, 3 minutes each in hosted CI, no crashes. The longer nightly run has not happened yet |
| Coverage | 96% of lines in security-critical code; 93% overall |
| OpenSSL 3.0.2 | Unit and Python cross-check tests pass with Ubuntu 22.04's library |

**Do the tests catch real breakage?** Twelve security checks were disabled one at a time in separate copies. The tests caught all twelve, and an unmodified copy passed.

**Git cases tested:** edits, deletions, new and ignored files, symbolic links, line-ending conversion, clean filters, submodules, linked worktrees, SHA-256 repositories, unusual paths, shallow clones, repositories with no commits, and awkward user settings.

---

## 4. Hosted CI results

**First complete pass:** [run 51615826452](https://github.com/Zarqnix/stanch/actions/runs/51615826452), for commit `f1ad176`. It passed on its fifth attempt. Attempts 1–4 failed only because GitHub had no macOS machine free for some jobs. No check was loosened. The only failed job that was rerun is `ci-ok`, which fails whenever another job is missing.

**Latest commit, `862d64f`:** [run 51628293634](https://github.com/Zarqnix/stanch/actions/runs/51628293634) had not finished when this was written. Two jobs were waiting for a macOS machine: `sanitizers (macos-15)` and `receipts-cross-verify (macos-15)`. Every other job except the final `ci-ok` had passed. This commit changes only documents and the workflow, not Stanch's code.

| Check | Platforms | Result |
|---|---|---|
| Build and full test suite | Ubuntu 22.04 and 24.04, x86_64 and arm64, GCC and Clang | Pass (8 jobs) |
| Build and full test suite | macOS 15, Apple silicon and Intel | Pass |
| ASan and UBSan | Ubuntu 24.04, macOS 15 | Pass |
| Cross-platform receipts | Four platforms sign; Linux and macOS, x86_64 and arm64, verify | All valid receipts accepted, all altered ones rejected |
| Lint, static analysis, CodeQL, fuzzing, coverage | Ubuntu 24.04 | Pass |

**What hosted CI found**

| Problem | Fix |
|---|---|
| `crypto_apple.c` did not compile: `memset_s` is not declared by default | One shared `st_wipe` function on all platforms |
| Two test repositories made in the same second had the same commit ID | Their commit messages now differ |
| A test helper was unused on macOS | It is compiled only on Linux |
| The pinned Python `cryptography` package had no Intel Mac build | Pinned to 48.0.1, the last version that has one |

**Code scanning alerts.** The CodeQL job passes when the scan completes, even if it reports something. It reported two alerts, both rated high. I reviewed them and neither is exploitable:

| Alert | Why it is safe | Action |
|---|---|---|
| `src/gitstate.c:381`: a character is read before the length check | The text always ends in a NUL byte, so the read stays inside it. The write is within bounds | Conditions swapped (R4) |
| `src/util.c:43`: an allocation size comes from input | Inputs are capped first: 1 MiB for receipts, 256 KiB for policies, 256 MiB for Git output | Dismissed with this explanation (R4) |

**Still not tested:** Git LFS itself, and Ubuntu 22.04's original 5.15 kernel, because GitHub's runners use a newer one.

---

## 5. Known gaps and limits

1. **Fixed (R2): `verify` accepted receipts that say no sandbox was used.** It now accepts only `landlock` on Linux and `seatbelt` on macOS. There is no override, not even for tests.
2. **Stanch cannot produce a receipt by itself yet.** The signing code is finished, but only the test tool `mkreceipt` uses it until a sandbox exists.
3. **Merging or rebasing after a run usually invalidates the receipt**, because the code has changed. The agent must be run again.
4. **The signing key is not encrypted on disk.** File permissions protect it, as with an SSH key that has no passphrase.
5. **Stanch's own Git commands are not sandboxed yet.** The design requires this for the hash computed after a run, so it depends on the sandbox milestones.
6. **Not covered by the code hash:** uncommitted changes inside a submodule. Sparse checkouts are refused.

---

## 6. Changes from the approved design

| Change | Reason |
|---|---|
| The Git hash command has three more options: `--no-relative`, `--ignore-submodules=none`, `-O/dev/null` | To cancel user settings that could change the result |
| `verify --repo` checks the contents of `.stanch/` and `stanch_receipt.json` | Code could otherwise be hidden in paths the hash leaves out |
| `verify` returns 64 for incorrect arguments | To match the other commands |
| Sparse checkouts are refused | Every absent file would look deleted |

`DESIGN.md` already includes these changes.

---

## 7. How to check this yourself

Install the packages listed in [CONTRIBUTING.md](../CONTRIBUTING.md), then run:

```sh
cd /home/sagar/work/stanch
git show --stat e6deb01
make install-lint-tools
make ci
```

---

## 8. Decisions

**Done**

| ID | Decision | Result |
|---|---|---|
| **R1** | Approve Milestone 1 | Approved |
| **R2** | Reject receipts that name no known sandbox | Fixed in `e5766d5`, with no override |
| **R3** | Publish the repository and run hosted CI | Published. First complete pass on `f1ad176` |

GitHub's private vulnerability reporting was also turned on, because `SECURITY.md` tells people to use it.

**Approved after this report was first written**

| ID | Decision |
|---|---|
| **R4** | Resolve the two code scanning alerts as described in section 4 |
| **R5** | Protect `main`: require `ci-ok`, and block force-pushes and deletion |
| **R6** | Start Milestone 2 (macOS sandbox) on a feature branch once R4 and R5 are complete, beginning with refusal counting |

### What to know before Milestone 2

- **Most of the work can only be tested on GitHub's Macs.** In these first runs, jobs often waited 15 minutes and were then dropped. A Mac of your own would make this much faster.
- **The main risk is counting refusals.** It depends on Apple's system log, which may drop or merge events, or need administrator rights. I would test this first, before building the rest.
