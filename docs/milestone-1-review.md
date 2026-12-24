# Milestone 1 review: core and crypto

| | |
|---|---|
| Status | **Approved on 2026-12-24**, on condition that R2 was fixed. It has been |
| Date | 2026-12-24 |
| Commit | `e6deb01`, plus the fixes in sections 4 and 5 |
| Size | About 3,500 lines of C in `src/`, 1,550 lines of tests |
| Tested on | Ubuntu 22.04 and 24.04 (x86_64, arm64); macOS 15 (Apple silicon, Intel) |
| Design | [DESIGN.md](../DESIGN.md), approved with D1–D12 |

**Summary:** receipts can be signed, verified, chained and matched to code, and hosted CI is green on Linux and macOS. There is no sandbox yet, so `stanch run` and `stanch mcp` always refuse with exit code 71. This document describes commit `e6deb01`, except where a later change is noted.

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
| Pull request CI | Done, and green | `.github/workflows/` |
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

**Verifying a receipt** (`src/receipt.c:258`). Checks run in this order: size and syntax, schema, canonical form, public key, `key_id`, signature. The file must be exactly the canonical bytes, so even an added space makes it `INVALID`.

**Signatures** (`src/crypto/ecdsa.c:70`). Every ECDSA signature has a second, mirrored form that is also mathematically valid. Stanch accepts only one of the two, so a receipt has exactly one valid signature encoding.

**Matching code to a receipt** (`src/cmd_verify.c:63`). Stanch recomputes the hash of all changes since the run started and compares it with the receipt. With `--base`, it also confirms that every earlier commit in the branch is covered by a receipt in the chain (`src/cmd_verify.c:19`).

**Protection against Git tricks** (`src/gitstate.c:24` and `:354`). User settings, replacement refs, hooks and `fsmonitor` cannot change the hash or run programs while it is computed. The receipt paths are outside the hash, so they are checked to contain nothing but receipts.

**Signing key** (`src/crypto/keystore.c:81`). The key is created on first use with mode `0600` in a `0700` directory. Looser permissions and symbolic links are refused.

---

## 3. Test evidence

`make ci` runs eight checks: GCC tests, Clang tests, sanitizers, fuzzing, clang-tidy, the GCC analyzer, coverage and lint. All pass.

| Area | Result |
|---|---|
| Unit tests | About 2,040 checks, 0 failed |
| Integration tests | 85 checks, 0 failed |
| Tampering | Every other value of every byte in a test receipt was rejected, as were single-byte insertions and deletions |
| Second implementation | Stanch and an independent Python verifier accept each other's receipts and reject the same invalid ones |
| ASan and UBSan | Clean on the full suite |
| Fuzzing | Three fuzzers, 20 seconds each, no crashes. This is only a quick check |
| Coverage | 96% of lines in security-critical code; 93% overall |
| OpenSSL 3.0.2 | Unit and Python cross-check tests pass with Ubuntu 22.04's library |

**Do the tests catch real breakage?** Twelve security checks were disabled one at a time in separate copies. The tests caught all twelve, and an unmodified copy passed.

**Git cases tested:** edits, deletions, new and ignored files, symbolic links, line-ending conversion, clean filters, submodules, linked worktrees, SHA-256 repositories, unusual paths, shallow clones, repositories with no commits, and awkward user settings.

---

## 4. Hosted CI results

The first complete pass is [run 51615826452](https://github.com/Zarqnix/stanch/actions/runs/51615826452), for commit `f1ad176`. It passed on its fifth attempt. Attempts 1–4 failed only because GitHub had no macOS machine free for some jobs. No check was loosened, and no job that had run and failed was retried.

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

All three were approved on 2026-12-24.

| ID | Question | Recommendation |
|---|---|---|
| **R1** | Approve Milestone 1? | **Yes**, with R2 included |
| **R2** | Make `verify` reject `backend: "none"`? | **Yes.** It is a small change that matters for the merge gate |
| **R3** | Create the public repository `Zarqnix/stanch` and push `main`? | **Yes, before Milestone 2.** It is the only way to test macOS without a Mac. The code becomes public as soon as it is pushed |

If all three are approved, the order is: fix R2, run `make ci`, create the repository and push, fix whatever the first CI run finds, and report the results. **Milestone 2 starts only after a separate approval.**
