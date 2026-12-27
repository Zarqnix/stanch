# Stanch design

| | |
|---|---|
| Status | **Milestone 0 approved on 2026-12-24**, including D1–D12. Milestone 1 approved the same day: see [docs/milestone-1-review.md](docs/milestone-1-review.md). Milestone 2 approved the same day: see [docs/milestone-2-review.md](docs/milestone-2-review.md). Milestone 3 approved on 2026-12-25: see [docs/milestone-3-review.md](docs/milestone-3-review.md). Milestone 4 approved the same day: see [docs/milestone-4-review.md](docs/milestone-4-review.md). Milestone 5 approved the same day, up to a first pre-release: see [docs/milestone-5-review.md](docs/milestone-5-review.md) |
| Date | 2026-12-24 |
| Owner | Zarqnix Private Limited |

Stanch runs an AI coding agent or local MCP server inside an OS sandbox and writes a signed receipt describing the run. A CI job can verify that receipt offline before the code is merged.

Labels used in this document:

- **[Verified]**: tested on the development machine (Ubuntu 24.04.5, kernel 6.8, x86_64) or confirmed in the vendor documentation listed in section 13.
- **[To test]**: expected, but must be proven in the named milestone before anything relies on it.
- **[D1]**–**[D12]**: a reviewed decision. All are collected in section 11.

---

## 1. Goals and limits

### Goals

1. Confine a process tree to one workspace and a declared network policy, using only OS mechanisms.
2. Refuse to run when that confinement cannot be established.
3. Produce a receipt that any third party can check offline, in any language.
4. Ship as one small C11 binary, with no daemon, container runtime or cloud service.

### What a receipt proves

| Claim | Proven? |
|---|---|
| The receipt has not changed since it was signed | Yes, by the signature |
| It was signed by a particular key | Yes, if the verifier pins that key with `--allowed-key-id` |
| The code being merged is the code Stanch saw at the end of the run | Only if CI recomputes the Git diff hash (section 5.4, **[D2]**) |
| The sandbox was really active | **Not mathematically.** This is a statement by the key holder |

The last row matters for product wording. A developer who controls both the laptop and the signing key can sign a false receipt. Hardware keys prevent key theft, but not misuse by the key's owner. Resisting a dishonest developer requires running Stanch on a machine they do not control, such as a CI runner with its own key.

"Mathematically proves an agent stayed inside its boundaries" is therefore stronger than the product can support. Suggested wording: **"Contains the agent with OS-enforced boundaries, and produces a tamper-evident, signed record of the run."** **[D1]**

### Out of scope

- Kernel exploits, hardware side channels, and an already compromised host or root user.
- Judging whether the agent's code is good or safe. Contained code can still be malicious.
- Preventing data leaks through a host the user has allowed (section 7.3).
- Windows. WSL2 stays "untested" until it passes on real Windows 11 hardware.

---

## 2. Threat model

### Assets

User secrets (`.env`, SSH, cloud and GPG credentials), files outside the workspace, the Stanch signing key, receipt integrity, and the host network.

### Attackers

| ID | Attacker | Position |
|---|---|---|
| A1 | Prompt-injected or misbehaving agent | Runs any code inside the sandbox |
| A2 | Malicious MCP server or dependency | Same as A1 |
| A3 | Pull request author | Controls the submitted code and receipt |
| A4 | Developer holding a signing key | Can sign anything; only partly addressed (section 1) |

### Threats and controls

| # | Threat | Control | Remaining risk |
|---|---|---|---|
| T1 | Read secrets on disk | Deny by default; sensitive paths masked | Secrets under unusual names inside the workspace; secrets already committed to Git history |
| T2 | Read secrets from environment variables | Environment allowlist **[D6]** | Variables the user explicitly passes |
| T3 | Write outside the workspace | Seatbelt; Landlock plus read-only mounts | Kernel bugs |
| T4 | Send data out over the network | `--net=none` by default **[D5]** | Allowed hosts |
| T5 | Plant code that Git runs later, outside the sandbox | `.git/config`, hooks and related files are write-protected | See T6 |
| T6 | Plant code that other tools run later (`package.json`, `Makefile`, editor tasks) | Editor and agent config protected **[D7]** | Build files must stay writable. **Run builds in the sandbox too** |
| T6a | Plant a program or library that **Stanch itself** starts later, outside the sandbox | Only a Git from a system folder; system folders only for its helpers; the system's own libraries first (section 5.4) **[R34]** | A project folder on `PATH` still lets the command plant programs that the *user* starts later |
| T7 | Weaken the next run's policy | `stanch.toml`, `.stanch/` and receipts are write-protected. A policy file that a command could change or replace is refused **[R58]** | A policy kept in a folder without Git where commands also run |
| T8 | Steal the signing key or forge a receipt | Key is outside the workspace and invisible inside; signing happens in the parent process | A4 |
| T9 | Escape through a local service (Docker socket, SSH agent, D-Bus) | Sockets hidden on Linux, denied on macOS | Services listening on TCP when `--net=allow` is used |
| T10 | Outlive the run | PID namespace on Linux; process tracking on macOS | macOS stragglers remain confined (section 6.1) |
| T11 | Submit an unrelated valid receipt with malicious code | CI recomputes the diff hash **[D2]** | None if enabled; **wide open if not** |
| T11a | Undo work that was merged after the check, or that the named base lacks | Compare with the newest commit of the base branch, and require branches to be up to date before merging | **Must be configured by the repository owner.** Stanch cannot know that the base has moved |
| T12 | Replace a receipt with one signed by a new key | Pinned key IDs | Fully exposed if no key is pinned |
| T13 | Edit the gate workflow in the same pull request | Repository ruleset or required workflow; CODEOWNERS on `.github/` | Must be configured by the repository owner |
| T14 | Tamper with a Stanch release or its build | Pinned actions, no stored credentials, provenance, reproducible Linux builds (section 9) | A compromised maintainer account |

---

## 3. Architecture

```text
 stanch (parent, outside the sandbox)
 ├─ 1. Parse CLI and policy; resolve the workspace
 ├─ 2. Load signing key; snapshot Git state
 ├─ 3. Probe OS support ─────────────── unsupported ──► exit 71, nothing runs
 ├─ 4. Start sandboxed child
 │      ├─ apply containment
 │      ├─ run canary checks ────────── any escape ───► exit 71, nothing runs
 │      └─ exec the command
 ├─ 5. Forward signals; count refusals; run egress proxy if needed
 ├─ 6. Child exits: stop remaining processes
 ├─ 7. Compute the Git diff hash
 └─ 8. Canonicalize, sign, atomically write the receipt
```

**Canary checks.** Asking the kernel whether a feature exists is not enough. Just before `exec`, the confined child tries to read a masked path, write outside the workspace and, under `--net=none`, open a connection. If any attempt succeeds, the command never starts. Canary refusals are not counted.

**Workspace.** This is the Git top-level directory if the current directory is in a repository, otherwise the current directory. Stanch prints it at startup. It refuses `/`, the home directory, or any directory containing the signing key.

### 3.1 Directory layout

Files are created in the milestone shown.

```text
stanch/
├── DESIGN.md                     M0
├── README.md  LICENSE  SECURITY.md
├── Makefile                      M1
├── include/stanch/               M1  Internal interfaces
├── src/
│   ├── main.c  cli.c             M1  Entry point and argument parsing
│   ├── policy.c  toml.c          M1  Effective policy; strict TOML subset
│   ├── json.c  jcs.c             M1  Strict parser; RFC 8785 output
│   ├── receipt.c  chain.c        M1  Schema, verification, chaining
│   ├── gitstate.c                M1  HEAD and diff hash
│   ├── util.c  random.c          M1  Memory, I/O; getrandom + fallback
│   ├── crypto/
│   │   ├── crypto.h              M1  Signer interface
│   │   ├── ecdsa.c  keystore.c   M1  Shared encodings; key file handling
│   │   ├── crypto_openssl.c      M1  Linux
│   │   └── crypto_apple.c        M1  macOS Security framework
│   ├── sandbox/
│   │   ├── sandbox.h             M1  Backend interface
│   │   ├── macos_seatbelt.c      M2
│   │   ├── seatbelt_profile.c    M2  Builds the rules; tested on every platform
│   │   ├── macos_log.c           M2  Reads the system log
│   │   ├── refusals.c            M2  Counts refusals; tested on every platform
│   │   ├── protect.c             M3  Finds the files that need protection
│   │   ├── linux_run.c           M3  Outside: plans, starts and tidies up
│   │   ├── linux_helper.c        M3  Inside: helper, process 1, last checks
│   │   ├── linux_namespaces.c    M3  Namespaces and the new root
│   │   ├── linux_landlock.c      M3
│   │   ├── linux_seccomp.c       M3
│   │   └── linux_init.c          M3  Waits, forwards signals, counts if asked
│   ├── net/proxy.c               M4  Host allowlist proxy, a process of its own
│   ├── supervise.c               M2  Signals and process cleanup
│   ├── cmd_run.c  cmd_verify.c   M1–M3
│   └── cmd_selfcheck.c           M2
├── packaging/
│   ├── apparmor/stanch           M3
│   ├── install.sh                M5  Goes into each release archive
│   └── homebrew/stanch.rb        M5  Formula for the tap's repository
├── tests/
│   ├── unit/  fuzz/              M1
│   ├── vectors/                  M1  Shared JCS and receipt test vectors
│   ├── interop/                  M1  Independent Python verifier
│   ├── tools/mkreceipt.c         M1  Signs test receipts; never installed
│   ├── integration/              M1+
│   └── agents/                   M5  Real agents. Run by hand: they need an account
├── examples/                     M5  Start scripts for agents
├── tools/                        M1  Scripts behind `make ci`
├── docs/receipt-spec.md          M1  Standalone spec for other verifiers
└── .github/
    ├── CODEOWNERS  dependabot.yml  M1
    └── workflows/
        ├── ci.yml                M1  Pull request checks; grows each milestone
        ├── scheduled.yml         M1  Nightly fuzzing and weekly checks
        └── release.yml           M5  Build twice, compare, test, attest, approve, publish
```

`stanch-action` and `homebrew-tap` are separate repositories, created in Milestone 5 after approval.

**Build system: a plain Makefile.** The project is small and has two platforms, so CMake would add a dependency with little benefit.

**Dependencies**

| Platform | Crypto | Other |
|---|---|---|
| Linux | OpenSSL 3 `libcrypto`, dynamically linked so distribution security fixes apply | glibc |
| macOS | Security framework and CommonCrypto | System libraries |

macOS does not provide a public OpenSSL for applications to link. The Security framework avoids bundling one and is also the route to Secure Enclave keys. `git` is a runtime requirement on both platforms.

---

## 4. Command behaviour

### 4.1 Exit codes

| Command | Code | Meaning |
|---|---|---|
| `run`, `mcp` | child's code | Child exited normally |
| | 128 + N | Child was killed by signal N |
| any | 64 | Bad arguments or invalid policy |
| | 70 | The run finished, but no receipt was written: it could not be, or the command created protected files (section 6.2) |
| | **71** | **Containment unavailable, or no trustworthy Git (section 5.4); the command was not run** |
| | 126 / 127 | Command not executable / not found |
| `verify` | 0 / 1 / 2 | `VALID` / `INVALID` / could not read the input |
| `selfcheck` | 0 / 1 / 71 | Passed / failed / unsupported system |

A child can itself exit with 64, 70 or 71. A receipt recording `exit_code: 71` means the child returned it. When Stanch refuses to run, it writes no receipt and prints a line starting `stanch: refused:`.

### 4.2 `stanch mcp`

- Standard input and output belong to the MCP protocol. Stanch writes only to standard error.
- The workspace is **read-only**, with a private temporary directory for scratch files. **[D8]**
- Receipts go to `.stanch/mcp/<utc-time>-<random>.json`, so several servers cannot overwrite each other or the agent's receipt.
- An MCP receipt names the commit but has no `git_diff_sha256`. A server cannot change the read-only workspace, and an agent may be changing it while the server ends, so the receipt makes no claim about the code. The agent's own receipt covers that.
- **It is two processes [R41].** Claude Code kills its MCP servers about half a second after it finishes, and nothing can act on `SIGKILL`. The process that the client starts therefore only passes signals on. A second one, in a session of its own, does the work. When the first is gone, the second kills the server at once and writes the receipt. The system log may take about 3 seconds of that; if it is not done by then, the refusal count is null. **After 5 seconds a timer ends the second process and everything it started,** whatever it is waiting for, so nothing can stay behind. If the second process cannot be started, nothing runs.
- There is still no receipt if both processes are killed, if the time runs out, or if the computer shuts down.
- Servers started through `npx` or `uvx` normally download code, so they fail under `--net=none`. Install them first.
- Starting `stanch mcp` inside `stanch run` is unsupported. The inner server already inherits the outer sandbox.
- `stanch mcp` takes `--net`, `--net-allow`, `--count-refusals` and `--policy`, but not `--chain`. A policy can pass named environment variables, such as an API token, and add paths to read. It cannot make anything writable: a policy with `filesystem.write` is refused. The workspace stays read-only and the built-in sensitive paths stay locked. **[R17]**

### 4.3 Policy file

`stanch.toml` accepts a strict subset of TOML: tables, strings, booleans and string arrays. Unknown keys are errors.

```toml
[filesystem]
read  = ["~/.config/example-tool"]   # extra read-only paths
write = ["~/.claude"]                # extra writable paths
allow_env_templates = [".env.example"]

[network]
mode  = "allowlist"                  # none | allow | allowlist
allow = ["api.anthropic.com"]

[environment]
pass = ["ANTHROPIC_API_KEY"]
```

**A path must not go through a link,** except for links that belong to the system. A command of an earlier run could have replaced a folder on the way by a link to your home directory **[R53]**. Stanch names the real path to write instead. Two cases are inconvenient:

- **Settings kept elsewhere, on Linux.** If `~/.tool` is a link to `~/dotfiles/tool`, a policy can allow the real folder, but `~/.tool` does not exist inside. The tool must be told where its settings are.
- **Homebrew.** The links in its `opt` folder belong to you, so a policy must name the folder in `Cellar`, which changes with each version.

**A command must not be able to change its own policy [R58].** Stanch refuses a policy file that a command could write to or replace, now or in a run in another repository. Inside a repository, only a `stanch.toml` at the top is accepted. Its name is write-protected, and the top folder cannot be moved from inside. Deeper down, a command could move the folder away and put one with another `stanch.toml` in its place. Outside any repository, every name is accepted, but not in a folder that the policy itself makes writable, and not through a link. Stanch cannot know which other folders without Git you have run commands in: do not keep policies there.

A policy cannot unlock the built-in sensitive paths. The only exception is exact template names under `allow_env_templates`. Command-line options override the file. Stanch reads the file only when `--policy` is given, and never discovers one silently.

### 4.4 Real agents need more than the workspace

A strict workspace-only sandbox stops most agents from working:

- **They store state in the home directory**, for example `~/.claude` or `~/.codex`.
- **They call a hosted model.** A cloud-backed agent cannot function under `--net=none`. It needs `--net-allow <model-api-host>`.
- **They may keep credentials in the macOS Keychain.** Allowing Keychain access would expose far more than one token, so Stanch denies it. Users pass an API key through `[environment]` instead.

The default stays strict, and `examples/` has a tested start script and policy for each agent that has been tested: so far Claude Code. An agent's state directory often contains its own login token, so exposing it is a visible, opt-in choice. **[D4]**

---

## 5. Receipt specification

### 5.1 Fields

| Field | Type | Definition |
|---|---|---|
| `schema_version` | integer | `1` |
| `tool` | string | `"stanch"` |
| `tool_version` | string | Semantic version |
| `key_id` | string | SHA-256 of the public key (DER SubjectPublicKeyInfo), lowercase hex |
| `public_key` | string | The same DER bytes, base64. **Addition to the brief [D3]** |
| `timestamp_utc` | string | Run end, `YYYY-MM-DDTHH:MM:SSZ`, from the local clock and so not independently trusted |
| `platform` | object | `os`, `arch`, `backend`, `backend_version` (strings). `verify` accepts only `landlock` on Linux and `seatbelt` on macOS, with no override |
| `command` | array of strings | Exact arguments |
| `exit_code` | integer | As in section 4.1 |
| `policy_hash` | string | SHA-256 of the effective policy (section 5.5) |
| `network_mode` | string | `none`, `allow` or `allowlist` |
| `refusal_count` | integer or null | Exact number of refused operations, or null if it is not known. Always null on macOS (section 6.1). On Linux, null unless `--count-refusals` was given (section 6.3) |
| `refusal_count_min` | integer or null | At least this many operations were refused. Null means nothing is known, not zero. Never above `refusal_count` **[R7]**. On Linux, always the same as `refusal_count` **[R11]** |
| `git_head_sha` | string or null | `HEAD` when the run **started** |
| `git_diff_sha256` | string or null | Section 5.4 |
| `previous_receipt_hash` | string or null | Section 5.6 |
| `signature` | string | Section 5.3 |

All fields are always present. Unknown, missing or duplicate fields make a receipt `INVALID`.

**Why `public_key` is needed:** `key_id` is only a hash. Without the key itself, `stanch verify receipt.json` has nothing to check the signature with.

**Command-line secrets:** arguments are recorded exactly, so a token on the command line would end up in the receipt. The documentation will direct users to environment variables. Environment values are never recorded.

### 5.2 Canonical form

Receipts use RFC 8785 (JCS), with these restrictions to remove ambiguity between languages:

- The only numbers are integers within ±(2^53 − 1).
- Strings must be valid UTF-8, with no Unicode normalization. If a command argument is not valid UTF-8, Stanch refuses to run.
- Field order follows UTF-16 code units, as RFC 8785 requires.
- The parser has fixed limits: 1 MiB per file and 8 levels of nesting.

**The file on disk must be exactly the canonical bytes**, with no trailing newline. `verify` parses the file, re-serializes it and compares the two. Even added whitespace therefore produces `INVALID`, which meets the single-byte rule for the whole file.

### 5.3 Signature

1. Remove `signature` and serialize the remaining object with JCS.
2. Sign those bytes with ECDSA P-256 and SHA-256.
3. Encode as 64 raw bytes, `r || s`, in standard padded base64.

OpenSSL and Apple both produce DER signatures, so each backend converts to this fixed-length form. For any ECDSA signature there is a second valid one, `(r, n − s)`. Stanch always writes the lower `s` and rejects the higher, leaving one accepted form. Third-party verifiers must apply the same rule. Base64 decoding is strict.

**Verification order:** size and syntax → schema → canonical bytes → `key_id` matches `public_key` → key is a valid P-256 point → signature → allowed key → chain.

If no key is pinned, the output says so plainly:

```text
VALID (signature only; signer is not pinned, use --allowed-key-id)
```

**Keys.** The first run creates a key in `~/.config/stanch/` (Linux) or `~/Library/Application Support/stanch/` (macOS), with mode `0600` in a `0700` directory. Stanch refuses keys with looser permissions. The signer interface has only `public_key()` and `sign()`, so a Secure Enclave backend can be added without changing the receipt.

### 5.4 Git binding

**Hashing `git diff` text does not work.** Its output changes with user settings. In a test, changing one setting (`diff.noprefix`) changed the hash of the same change. **[Verified]**

Stanch hashes Git's raw tree comparison instead:

1. Create a temporary index and object directory, so the user's index and repository are untouched.
2. Load the starting commit and add the current working tree, respecting `.gitignore`.
3. Write a tree and compare it with the starting commit:

```text
git diff-tree -r -z --raw --no-renames --no-abbrev --no-relative \
  --ignore-submodules=none -O/dev/null <git_head_sha> <tree> \
  -- . ':(exclude,top)stanch_receipt.json' ':(exclude,top).stanch'
```

4. `git_diff_sha256` is the SHA-256 of that output, which lists each changed path, mode and content ID.

A prototype covered a modified file, a deletion, an untracked file with a space in its name, an executable-bit change and an ignored file. A separate clone with different diff settings produced **the same hash after commit**. A later edit changed it, and hashing left no objects in the repository. **[Verified]**

**Details**

- The hash covers everything since `git_head_sha`, including edits made before the run. It shows the final state, not who wrote each line.
- An untracked file that is neither ignored nor committed causes a mismatch in CI. This is intentional, and the error will list likely causes.
- In a repository using SHA-1 object IDs, this binding inherits Git's SHA-1 collision resistance.
- Submodules, linked worktrees, line-ending conversion, clean filters and SHA-256 repositories are tested. Git LFS uses a clean filter, but has not itself been tested.
- A dirty file *inside* a submodule is not covered. Only the submodule's commit is.
- Sparse checkouts are refused, because every absent file would look deleted.
- A new file that is ignored but later added with `git add -f` causes a mismatch.
- `.stanch/` and `stanch_receipt.json` are outside the hash. So `verify --repo` requires every file that was added or changed there to be a valid receipt, signed by a trusted key if any is named **[R54]**. Otherwise code could be hidden there.
- **Several common ancestors, or an incomplete history, are refused [R53].** After merges in both directions, a branch and its base can have more than one nearest common ancestor. What the branch changes then depends on which is asked about. Until `0.1.0-rc.4`, someone else's receipt could be reused there to undo work on the base.
- **Nothing in the repository may keep Stanch waiting.** A pipe named `.gitignore` makes Git wait for ever. Before hashing, Stanch refuses such files, and links to them inside `.git`. For everything else, such as a linked folder that holds a pipe, every Git command has a time limit: 15 minutes for hashing the files, 2 minutes otherwise. When the limit passes, Stanch stops Git and fails. A helper that Git itself had started can stay behind, waiting.
- **Git is itself an escape route.** Repository settings can make Git run programs. Stanch therefore runs its own post-run Git commands inside a sandbox with no network, with hooks and `fsmonitor` disabled. If `.git` or its protected files changed during the run, it does not run Git, and records `git_diff_sha256` as null.

- **Which Git runs [R34].** A folder that a command can write to is often on `PATH`: a virtual environment in the project, or `node_modules/.bin` under `npm run`. Stanch therefore ignores every folder on `PATH` that is not in `/usr`, `/bin`, `/sbin` or `/opt`, that others than root can change (Homebrew's own `bin` folders are the exception), that is part of any repository, or that is inside the workspace or a path the policy makes writable. It starts Git by its full path, before the command runs, and passes only the remaining folders to it, so that a helper such as `git-lfs` comes from them too. With no such Git, Stanch refuses with exit 71. People who keep Git or `git-lfs` only in their home directory must install it in a system folder.
- **Libraries.** `LD_LIBRARY_PATH` can name a project folder, and an empty part of it means the current one. The Linux build looks in the system's library folders first, and Git gets neither `LD_*` nor `DYLD_*`. The macOS build uses the hardened runtime, which makes the system ignore `DYLD_*` while System Integrity Protection is on. GitHub's Macs have that protection off, so the test was run by hand on a Mac with the protection on (macOS 27.2.1), and passed.

**Checking it in CI [D2].** The brief's `verify` command checks only the receipt. On its own, an attacker could attach any valid receipt to any code (T11). This option closes the gap:

```text
stanch verify <receipt.json> --repo <dir> [--base <sha>] [--head <sha>]
```

This recomputes the hash between `git_head_sha` and the pull request head. It also requires `git_head_sha` to equal the pull request's merge base, or the chain to cover the gap, so that earlier unrecorded commits cannot slip through.

### 5.5 Policy hash

The hash covers the JCS form of the **effective** policy: built-in rules, file and command-line options combined. Paths are written as `$WORKSPACE` and `$HOME`, so usernames are not exposed, and the same policy has the same hash on every machine. The exception is a path through a link of the system, such as `/lib`: it counts as the folder that the link leads to, which can differ between systems. An organization can then compare the hash with an approved value.

### 5.6 Chaining

`previous_receipt_hash` is the SHA-256 of the previous receipt's complete file. `--chain` verifies that receipt before linking to it.

The brief leaves two gaps, which this design fills:

- **Overwriting.** Every run writes `stanch_receipt.json`, destroying the previous link. Stanch therefore also keeps a copy at `.stanch/receipts/<sha256>.json`.
- **Meaning of `--chain-root`.** `verify` follows `previous_receipt_hash` through that archive until it reaches the receipt whose hash is `--chain-root`, checking each one. A missing link, invalid receipt or loop is `INVALID`.

Without `--chain-root`, `verify` reports that the chain was not checked. With `--allowed-key-id`, every receipt in the chain must use an allowed key.

A chain detects edited or removed links in the middle. It cannot reveal that a user ran an agent without Stanch or omitted the newest receipt. The Git check covers the resulting code.

---

## 6. OS containment

### 6.0 Shared rules

**Write-protected, at any depth in the workspace:**

- **Git:** the `.git` entry itself, and inside it `config`, `config.worktree`, `commondir`, `gitdir`, `hooks`, `info`, `modules` and `worktrees`
- **Editors and agents [D7]:** `.vscode/`, `.idea/`, `.mcp.json`, `.claude/settings.json`, `.claude/settings.local.json`, and the `.claude` entry itself
- **Stanch:** `stanch.toml`, `.stanch/`, `stanch_receipt.json`

`git add` and `git commit` work. These do not, because each needs to write a protected file: `git config`, `git remote add`, `git init`, `git clone` into the workspace, and commits inside a submodule or linked worktree.

**Unreadable:** `.env` and `.env.*` at any depth; `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`; and Stanch's own keys. This includes `.env.example` unless the policy allows it.

**Both platforms:** close inherited file descriptors, filter the environment, use a private temporary directory, and resolve symbolic links before building rules.

### 6.1 macOS: Seatbelt

**Launch.** Stanch runs `/usr/bin/sandbox-exec` by absolute path with a generated profile. Paths are passed as parameters, never inserted into profile text. `sandbox-exec` is deprecated and Apple does not document the profile language, so an OS update could change behaviour. The canary checks turn that into a refusal instead of a silent failure.

**Profile outline**

```scheme
(version 1)
(deny default (with message "stanch-<random>"))
; listed system directories, sysctls and Mach services
(allow file-read* file-write* ... (subpath (param "WORKSPACE")))
; the last matching rule wins, so protections come last
(deny file-write* file-link (regex #"/[.][Gg][Ii][Tt]/[Hh]...") ...)
(deny file-read-data file-write* ... (regex #"/[.][Ee][Nn][Vv]([.][^/]*)?(/|$)"))
```

- **Case.** macOS file systems usually ignore case, so protected names match in any case. A few Unicode characters, such as the long s, are treated as plain letters, so protected names spelled with them are refused too.
- **No keychain, LaunchServices or launchd.** Each could act outside the sandbox. `open`, `osascript` and keychain logins therefore fail.
- **Other programs' details stay hidden.** The process list with arguments and environment is not readable.
- **`.env` files** can be seen in a listing, but not read or changed.
- **Redirected files** outside the workspace work. The command may also ask for their size and type, which macOS 27 requires.
- **`~/.gitconfig` is not readable.** Stanch passes only the user's Git name and email to the command.

**Refusal counting [R7].** Seatbelt reports refusals to the macOS system log, and macOS can lose those reports without saying so. An exact count is therefore not possible. Receipts from macOS carry a **minimum**, and `refusal_count` is always null. The measurements are in [docs/milestone-2-refusal-counting.md](docs/milestone-2-refusal-counting.md).

- Each run has a random tag, so only its own refusals are counted.
- Repeated refusals arrive as one line plus "N duplicate reports", which is added to the count.
- Stanch reads both the live log and the saved log, and uses the higher number. It does not add them, because they describe the same events.
- When the Mac is busy, the saved log can return an event twice, with the same time and thread. Stanch counts it once. Before `0.1.0-rc.2` it counted both, so that a receipt could claim more refusals than there were. One self-check on its own never showed this, so CI runs four at the same time.
- After the command ends, Stanch causes marker refusals. A log that shows no marker is not trusted. If neither log shows one, the minimum is null.
- A standard (non-administrator) account cannot read the log, so its minimum is null.

That the minimum never exceeds the true number is supported by tests, not by any statement from Apple. A low minimum is not evidence that few operations were refused.

**Signals and orphans.** The command gets its own process group and, when interactive, the terminal foreground. `Ctrl-C`, `SIGTERM` and `SIGHUP` are forwarded. `SIGTERM` and `SIGHUP` become `SIGKILL` after 10 seconds, and a third `Ctrl-C` kills at once.

macOS has no PID namespace, and a process can leave its parent, group and session. It cannot leave its sandbox. After the command ends, Stanch asks the kernel which processes have this run's sandbox, and stops them. The query uses `sandbox_check`, which Apple does not document. If it is missing, Stanch prints a warning, and any process left behind stays confined.

**Git after the run.** Stanch hashes the changes with Git running under its own profile: no network, and writes only to a temporary directory and `.git/lfs`.

### 6.2 Linux: namespaces, Landlock and seccomp

**Landlock alone is not enough.** It grants access to directory trees and has no rule for denying a file inside an allowed tree. It cannot allow the workspace while hiding `.env` within it. Mount namespaces fill that gap, so both layers are mandatory.

| Layer | Purpose |
|---|---|
| User namespace | Permission to build the rest without root. The user and group IDs stay the same |
| Mount namespace | A new, read-only root that holds only what the command may see |
| PID namespace | The command sees only its own processes, and all of them end with the run |
| IPC, UTS, cgroup and network namespaces | Hide the host's shared memory, names, groups and network |
| Landlock | A second, independent wall around the same files |
| seccomp | Blocks system calls that could weaken the other layers |

**Processes.** `stanch run` starts a helper, which starts process 1 of the sandbox, which starts the command. The helper is a fresh copy of Stanch with an empty environment, so neither the signing key nor the caller's secrets are in its memory. If Stanch is killed, the kernel ends the helper and everything below it.

**What the command sees**

| Path | Access |
|---|---|
| `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/opt` | Read-only |
| The workspace, and paths the policy adds | As the policy says |
| `/tmp`, `/var/tmp`, `/dev/shm` | Private and empty. Deleted after the run |
| `/proc` | Its own processes only, read-only |
| `/dev` | `null`, `zero`, `full`, `random`, `urandom`, `tty` and new terminals |
| `/home`, `/run`, `/sys`, `/var`, `/boot`, `/root`, `/mnt` | Absent. This hides the Docker, SSH agent and D-Bus sockets |
| `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, Stanch's keys | Locked, even when a policy allows the directory above them |

**Protecting names inside the workspace.** Seatbelt can refuse a name wherever it appears. Linux cannot, so Stanch works in three steps:

1. **Before the run,** it walks the workspace. Each existing secret is covered by an unreadable blank. Each protected setting is made read-only. `.git` and `.claude` are pinned, so they cannot be renamed or replaced. Hard links and symbolic links to these files are found and treated the same.
2. **For the run,** it creates the well-known names at the top that do not exist yet, such as `.vscode` and `.mcp.json`, as read-only placeholders. It removes them afterwards.
3. **After every process has ended,** it walks every writable directory again. A protected name that appeared deeper down, such as `sub/.vscode` or a new nested `.git`, is renamed to `<name>.stanch-blocked`. Nothing is deleted. **The run then gets no receipt [R13]:** Stanch names the files and exits with 70, so a merge gate never accepts a run that tried to plant such files. The same happens if a directory could not be checked completely.

Step 3 cannot refuse the write when it happens. A program outside the sandbox that watches the folder, such as an editor, could act on such a file before the run ends.

**Landlock.** Stanch needs version 3 (kernel 6.2) **[D10]**. From version 5 it also limits device controls, and from version 6 it stops the command from reaching the host's abstract sockets and from signalling outside processes.

**seccomp** refuses: mounting and changing the root; new namespaces; `io_uring`, `bpf`, `perf`, `userfaultfd` and kernel keyrings; loading kernel modules; changing the clock; socket types other than Unix, IPv4, IPv6 and netlink; typing into the terminal; and every 32-bit system call. `clone3` reports "not supported", because a filter cannot see its options, and programs then use `clone`.

**Checks before the command.** After all rules are in place, the last step tries what must not work: read a protected file, change a read-only one, read and write outside the workspace, create a namespace and, under `--net=none`, connect. It also confirms that it has no privileges left, that Landlock is in force and that the root is read-only. If anything succeeds, the command never starts.

**Stanch's own Git after the run** has no network, cannot see the signing key or `/run`, and can write only to a temporary directory and `.git/lfs`.

**Known limits**

- A protected name created deep in the workspace is renamed after the run, not refused during it (step 3 above). The run gets no receipt.
- A `.env` file that a *host* program adds during the run is not covered.
- Walking the workspace takes time in very large trees. This has not been measured.
- `--net=allow` shares the host's network, including services on `localhost`. On kernels before 6.12, it also leaves the host's abstract sockets reachable.
- Programs that build their own sandbox, such as browsers, will not work inside. Nor will `sudo`.
- Background processes do not outlive the run.
- A Git directory inside the workspace that is not called `.git` cannot be protected, so Stanch refuses to run. Commits from linked worktrees fail, as on macOS.

**Kernels and systems**

| System | Kernel | Landlock | Result |
|---|---|---|---|
| Ubuntu 22.04 image on GitHub | 6.8 | 4 | **Passes** |
| Ubuntu 24.04 image on GitHub (x86_64, arm64) | 7.0 | 8 | **Passes**, with the AppArmor profile |
| Ubuntu 24.04 as installed, kernel 6.8 | 6.8 | 4 | Not tested as a whole. Its kernel and its AppArmor rules each pass above |
| Ubuntu 22.04, original kernel | 5.15 | 1 | **Refuses** with exit 71. Tested on the real kernel in a virtual machine |

**AppArmor on Ubuntu 24.04.** By default, creating a user namespace appears to succeed, but the process then has no powers in it. **[Verified]** Checking only that `unshare()` succeeded would give the wrong answer, so Stanch tries to use the namespace. GitHub's 24.04 machines apply the same restriction: an uninstalled copy of Stanch is refused there, and CI checks that it exits with 71.

The shipped profile follows Ubuntu's own pattern:

```text
abi <abi/4.0>,
include <tunables/global>

profile stanch /usr/{,local/}bin/stanch flags=(unconfined) {
  userns,
  include if exists <local/stanch>
}
```

- `sudo make install` installs it once. Running Stanch needs no `sudo`, and Stanch refuses to run as root.
- It matches fixed paths. The binary must be owned by root, because a user-writable path would let any program borrow the permission. A Homebrew or home-directory install on Ubuntu 24.04 will therefore exit 71.
- Stanch never suggests disabling the system-wide restriction. See [docs/install-linux.md](docs/install-linux.md).

**When Stanch exits 71:** Landlock is missing, disabled or too old; namespaces or capabilities are blocked; any mount, Landlock or seccomp step fails; or a check before the command succeeds. Each case names the cause. No flag bypasses this. A test makes every one of about 430 setup steps fail in turn and confirms that the command never starts.

### 6.3 Counting refusals on Linux [D9, R11]

**Counting is off by default.** Both refusal fields are then null, and nothing traces the command. `--count-refusals` turns it on, and both fields then hold the same number.

| | Default | `--count-refusals` |
|---|---|---|
| `refusal_count`, `refusal_count_min` | null, null | The number, twice |
| Added time | None | 11% to 33% in tests |
| `gdb`, `strace`, AddressSanitizer's leak check | Work | Fail, because Linux allows one tracer for each process |
| Protection | The same | The same |

The measurements, and the reasons for this choice, are in [docs/milestone-3-refusal-counting.md](docs/milestone-3-refusal-counting.md).

- **Stanch never signs a partial number.** Counting only what is cheap to count would leave out file refusals, so an agent that tried to read `.env` 5,000 times could show "at least 0".
- **The tracer only counts.** The kernel enforces every rule, so a counting error cannot open the sandbox.
- **What is counted:** calls that open, create, change, delete, rename or run a file and fail with "permission denied", "not permitted" or "read-only"; connections and messages refused because there is no network; and system calls that Stanch always blocks, including all 32-bit ones. The list is in `src/sandbox/linux_seccomp.c`. **Nobody can promise that it is complete, so the number is not called exact [R55].**
- **What is not:** looking up a file's details, and paths that do not exist in the sandbox, such as `/home`. Some programs look a file up before they open it, and give up there. A blocked attempt to read `~/.ssh` can then be missing from the count, as with `cat` on Ubuntu 26.04. Ordinary permission errors are counted too, since the kernel does not say which layer refused.

**macOS and Linux counts are not comparable.** A non-zero count is also normal, because tools often probe paths they do not need. The gate reports the count but should not fail on it by default.

---

## 7. Network control

### 7.1 Modes

| Mode | macOS | Linux |
|---|---|---|
| `none` | Seatbelt denies all network access | Empty network namespace; only a private loopback |
| `allowlist` | Only Stanch's local proxy port is reachable | Empty namespace, with one port that leads to Stanch's proxy |
| `allow` | Network permitted | Host network |

**Default: `none` [D5].** The brief does not state a default. Secure-by-default fits the product, and the error message will suggest `--net-allow`.

On macOS, `none` also blocks loopback, so local development servers fail. On Linux they work within the sandbox. With `allow`, programs can reach services on the user's machine and local network.

### 7.2 Host allowlist

Operating-system rules work with addresses and ports, not hostnames. Landlock's network rules cover ports only. Stanch therefore runs a small HTTP `CONNECT` proxy for the length of the run, with no separate daemon.

**The proxy is a process of its own.** It is a fresh copy of Stanch, started with an empty environment, so it holds neither the signing key nor the caller's secrets. It is confined as well: on Linux it can read only what looking up a name needs and can write nothing; on macOS it can write nothing and cannot read the key or `~/.ssh` and similar folders. It reads requests from the confined command, so a flaw in it must lead nowhere.

**How the command reaches it**

| | macOS | Linux |
|---|---|---|
| The sandbox's network | Seatbelt allows one destination: the proxy's port on `localhost` | Empty network namespace |
| The door | A port on the Mac's loopback interface | A port opened inside the empty network and handed to the proxy outside. Nothing else connects the two |

Programs find the proxy through `HTTPS_PROXY` and the related variables, which Stanch sets. `NO_PROXY` is cleared.

**What the proxy accepts**

- Only `CONNECT host:port`. Plain `http://` requests are refused.
- The host and port must be on the list exactly. A name without a port means port 443. There are no wildcards and no addresses in v1.
- It looks the name up itself, and connects only to a public address. Loopback, private, link-local and carrier ranges are refused, including cloud metadata services, and so are IPv6 forms that wrap such an address. It connects to the address it checked, without asking again.
- It does not decrypt traffic.

Each refusal is printed with the host's name. Refusals are added to the Linux count when `--count-refusals` is on, and to the macOS minimum when there is one.

### 7.3 Limits

An allowed host can still carry data out. Allowing `github.com` lets an agent push to any repository it has credentials for, and a model API receives whatever the agent sends. A host behind a shared CDN may also provide a route to other sites on it. `--net-allow` narrows exposure; only `--net=none` removes it.

- **Programs that ignore proxy settings cannot connect at all.** They fail; they do not get round the proxy. This includes SSH, so use HTTPS remotes for Git.
- **Node.js** follows the settings from version 24, for which Stanch sets `NODE_USE_ENV_PROXY`. Older versions need a proxy-aware client.
- **On macOS, other programs on the same Mac can use the proxy's port** while the run lasts. They gain nothing by it, since they are not confined anyway.
- **On macOS the command reaches no local service,** not even its own. On Linux it has a private loopback interface for its own servers.
- **On macOS the command cannot ask the system's certificate service,** except under `--net=allow`, and no option opens it in v1 **[R20]**. That service fetches data from the network for whoever asks, which would be a way round the list. Programs with their own list of certificate authorities, such as Node.js and Python, are not affected. Apple's `curl`, and Git through it, use the service for sites whose authority is missing from the list that ships with macOS, and fail to verify those sites.

---

## 8. Testing

| Area | Tests |
|---|---|
| JCS | RFC 8785 vectors within the supported subset; comparison with an independent implementation |
| Receipts | **Change every byte of a valid receipt in turn; all must fail.** High-`s`, bad base64, duplicate keys, wrong curve |
| Parsers | Fuzzing of JSON, TOML, log lines, the sandbox plan and proxy requests under ASan and UBSan |
| Git | Clean, dirty, untracked, renamed, no commits, no repository, worktree, submodule, LFS |
| Containment | An escape suite: symlinks, hard links, renames, `/proc`, sockets, `.git` replacement, nested namespaces |
| Planted programs | A `git`, a Git helper and libraries left in project folders on `PATH` and `LD_LIBRARY_PATH`; none may run outside the sandbox or change a receipt |
| The merge gate | A receipt reused to undo work on the base, incomplete histories, damaged commits, and files hidden among the receipts |
| What runs leave behind | A policy path replaced by a link, pipes with names that Git reads, and a reader of the messages that goes away |
| Fail-closed | Each setup step forced to fail; the command must never start |
| Refusals | 0, 1, 1,500 and 5,000. Linux: the true number with `--count-refusals`, and null without. macOS: the minimum is never above the true number, and an unreadable log gives null |
| Impatient clients | `stanch mcp` ended as Claude Code does it, killed outright, killed with its whole group, and left alone by a client that disappears. Each time: a valid receipt, and no process left |
| Signals | `Ctrl-C` with children, grandchildren and detached processes |
| Cross-platform | Linux receipt verified on macOS, and the reverse |

All code builds with `-std=c11 -Wall -Wextra -Werror` plus standard hardening flags. Randomness uses `getrandom()` with a `/dev/urandom` fallback, never `arc4random`.

The exit-71 tests run Stanch under a test tool that makes one chosen system call fail. Stanch itself contains no hidden switch for simulating this.

---

## 9. CI/CD and distribution

Users of a security tool must be able to trust how it is built. The pipeline therefore has two jobs: catch defects before merge, and let anyone check that a release came from the published source.

### 9.1 Rollout [D11]

The brief places CI in Milestone 5. I recommend **building it up from Milestone 1**, so each milestone is approved on test results and not on my word. Milestone 5 then adds only releases and distribution.

| Milestone | Pipeline work |
|---|---|
| M1 | `make ci` runs every local check. Pull request workflow for Linux builds, tests, sanitizers, fuzzing and static analysis; macOS crypto build |
| M2 | macOS sandbox, refusal and signal tests |
| M3 | Linux escape suite, exit-71 tests, cross-platform receipt job |
| M4 | Network isolation and MCP tests |
| M5 | Release pipeline, `stanch-action`, Homebrew tap |

Hosted CI has run at [Zarqnix/stanch](https://github.com/Zarqnix/stanch) since Milestone 1. `make ci` covers only the machine it runs on.

**Cost.** Standard GitHub runners, including arm64 and macOS, are free and unlimited for public repositories. A private repository would consume a limited allowance. No paid service is used.

### 9.2 Pull request checks

Every job below must pass before merging.

| Job | Runner | What it proves |
|---|---|---|
| `lint` | Linux | Formatting; workflow and shell script checks (`actionlint`, `zizmor`, `shellcheck`) |
| `build-linux` | Ubuntu 22.04 and 24.04, each on x86_64 and arm64 | Zero warnings with GCC and Clang; unit tests; OpenSSL 3.0.2 on 22.04; exit 71 without the AppArmor profile; then, installed, `selfcheck`, the Linux escape suite and every setup step failed in turn |
| `build-macos` | Apple silicon and Intel | Zero warnings; unit tests; `selfcheck`; the macOS escape suite, refusal bursts and signal handling. One job, because Mac runners are scarce |
| `sanitizers` | Linux and macOS | Full test suite under ASan and UBSan, including both sandboxes |
| `static-analysis` | Linux | CodeQL, `clang-tidy`, GCC `-fanalyzer` |
| `fuzz-smoke` | Linux | Each parser fuzzed for a few minutes, starting from saved inputs |
| `receipts-produce` → `receipts-cross-verify` | Linux and macOS | Each platform makes receipts with real sandboxed runs. Every platform verifies all of them and rejects tampered copies |
| `coverage` | Linux | Line and branch coverage reported; crypto, receipt and policy code must stay at or above 90% of lines |
| `ci-ok` | Linux | Passes only if every job above passed. This is the one required check |

`ci-ok` treats a **skipped or cancelled** job as a failure. Otherwise a security test that never ran could look like a pass.

**Rules for tests**

- No automatic retries. A flaky security test is a bug to fix.
- A test that hangs fails after a time limit and shows where it was waiting. One such hang is known and is not Stanch's: on macOS, AddressSanitizer can lock itself up when a program starts another one while a system thread asks for memory. Released builds do not contain AddressSanitizer.
- A test that cannot run on a platform is reported as "not run", and the support matrix must say so.
- Sandbox tests run as a normal user, never root, because root would hide permission failures.
- GitHub's 24.04 runners enforce the same user-namespace restriction as a desktop install. **[Verified]**

### 9.3 Scheduled checks

| When | Check |
|---|---|
| Nightly | Longer fuzzing of every parser, keeping new inputs; the sandbox, allowlist and MCP suites repeated five times on Linux and macOS, to expose failures that come and go |
| Weekly | Dependency updates for pinned actions, as pull requests |
| Weekly | Full suite on the newest macOS and Ubuntu runner images, so an operating-system change is noticed before users report it |
| Before each release | Boot a real 5.15 kernel in QEMU and confirm exit 71, with the archive that will be published. Hosted runners use newer kernels |

OpenSSF Scorecard is not used: the repository allows only actions made by GitHub, and Scorecard's is not one. `lint` refuses any other action, because a single one makes GitHub reject the whole workflow.

### 9.4 Securing the pipeline

| Risk | Control |
|---|---|
| A third-party action is hijacked | Every action pinned to a full commit SHA. Few third-party actions; updates arrive as reviewed pull requests |
| A pull request steals credentials | Default token is `contents: read`. No secrets in pull request jobs. `pull_request_target` is banned and checked by `lint` |
| Text from a pull request runs as a command | Untrusted values pass through environment variables, never directly into scripts |
| A poisoned cache reaches a release | Release builds use no caches or artifacts from other workflows |
| Stolen release credentials | None are stored. Release jobs use short-lived GitHub identity tokens |
| Rules are quietly weakened | Rulesets protect `main` and `v*` tags: no force-push, no deletion, signed commits, linear history |
| A credential or key is pushed by mistake | GitHub's secret scanning, which also blocks the push **[R36]** |
| A dependency has a known flaw | Dependabot alerts **[R36]** |
| Vulnerability reports have nowhere to go | `SECURITY.md` and GitHub private vulnerability reporting |

**Code review [D12].** CODEOWNERS covers `src/crypto/`, `src/sandbox/`, `.github/` and `packaging/`. GitHub does not let authors approve their own pull requests, so mandatory review would block a single maintainer. Until there is a second maintainer, all checks are mandatory but independent review is not, and the documentation will say so.

### 9.5 Release pipeline

A release starts from a signed `vX.Y.Z` tag, created only after your approval. The workflow is `.github/workflows/release.yml`.

```text
tag
  └─► check: tag is signed, and matches version and changelog; commit is on main; ci-ok passed;
  │          the code scanner has no open alert [R35]; the "release" environment has a
  │          required reviewer
        └─► build: 4 archives (Linux and macOS, x86_64 and arm64), each built twice
              └─► compare: the two builds; Linux archives must be identical
                    └─► test: install the real archives on fresh machines; run selfcheck;
                    │         confirm exit 71 on a real 5.15 kernel
                          └─► attest: build provenance for each archive
                                └─► ⏸ manual approval ("release" environment)
                                      └─► publish: GitHub Release, with SHA256SUMS and an SBOM
```

- **A rehearsal runs on every push to a milestone branch.** It does everything up to and including the test step. Attesting and publishing happen only for a tag.
- **The tested files are the published files.** Nothing is rebuilt after testing.
- **Archives are reproducible.** `make dist` gives the same bytes for the same commit: no debugging data, entries in a fixed order, and the commit's time in place of the build's. CI builds each commit in two folders and compares.
- **The Linux archives are built in an Ubuntu 22.04 container,** pinned by its digest, so that they run on 22.04 and later. Users still need no Docker.
- **Provenance.** GitHub artifact attestations record which commit and workflow produced each file. We will not claim an SLSA level until it has been checked.
- **SBOM.** An SPDX file lists the archives and the OpenSSL requirement.
- **Checking a release:** `gh attestation verify <archive> -R Zarqnix/stanch`, or compare with `SHA256SUMS`.
- **Published files never change.** A bad release is marked as withdrawn and replaced by a new version.
- **Pre-releases** (`v0.x.y-rc.N`) use the same pipeline and are published as pre-releases.
- **The action and the Homebrew formula are updated by hand,** through reviewed pull requests, with the hashes that the release prints. Doing it from the workflow would need a stored credential for the other repositories, which section 9.4 rules out.

**Tags are signed,** and the workflow refuses one that GitHub cannot verify. A rule on the repository keeps anyone, administrators included, from moving or deleting a `v*` tag. A release that fails therefore uses up its version number.

**Approval.** Publishing waits in the `release` environment for its required reviewer. The reviewer uses the same GitHub account that creates tags, so this is a deliberate pause and not a check by a second person.

### 9.6 Merge gate: `stanch-action`

The action has a repository of its own: [Zarqnix/stanch-action](https://github.com/Zarqnix/stanch-action).

- A composite action. `install.sh` downloads the release pinned in `release.txt` and checks its SHA-256 **before** unpacking or running it. `verify.sh` runs `stanch verify` and writes the job summary.
- A key must be pinned: with no `allowed-key-ids`, the action fails.
- Receipt values come from an untrusted pull request. They reach the scripts as data, never as part of a command, and are escaped before display.
- **It compares with the newest commit of the base branch,** not with the one in the event that started the workflow, which can be older (T11a). The example runs only for pull requests to `main`, and again when one is retargeted.
- The example uses `on: pull_request`, `permissions: contents: read`, full Git history, and the pull request's head commit instead of GitHub's temporary merge commit.
- **The receipt travels in the pull request** as a committed `stanch_receipt.json`, which is why the diff hash excludes it.
- Its tests cover a valid receipt, a tampered one, a missing one, an unpinned key, a key that is not allowed, a wrong download hash, a change after the run, and markup or shell text in receipt fields. They run in the action's own CI, against a Stanch built from a fixed commit of this repository. Another test confirms that the action fails while it pins no release.

### 9.7 Homebrew: `homebrew-tap`

`packaging/homebrew/stanch.rb` uses the exact archives and SHA-256 values of a release. It is for macOS only: on Ubuntu 24.04 a copy outside `/usr` cannot create a sandbox (section 6.2), so Linux users install the archive with its `install.sh`. In the tap's own repository, CI will run `brew audit --strict`, install the formula and run `brew test` before merge. None of that can run before a release exists.

### 9.8 Limits to document

- A pull request can edit its own workflow file. The gate needs a repository ruleset to be meaningful (T13), which must also require branches to be up to date (T11a).
- Provenance shows where a binary was built. It does not show that the source is free of flaws.
- Attestations for a public repository are recorded in a public transparency log.
- Apple notarization requires a paid developer membership, so it is not planned. Homebrew is the intended macOS install route.

---

## 10. Support matrix

A row changes only when a recorded test passes. Receipt handling is tested on macOS 15 and Ubuntu 22.04 and 24.04, but a platform counts only once its sandbox works.

| Platform or agent | Status |
|---|---|
| macOS 15 (arm64, x86_64) | Sandbox passes `selfcheck` and the escape suite |
| macOS 26 (arm64) | Sandbox passes `selfcheck` and the escape suite |
| macOS 27 (arm64) | Sandbox passes `selfcheck` and the escape suite |
| macOS, other versions | Untested |
| Ubuntu 24.04 on GitHub's machines (x86_64, arm64; kernel 7.0) | Sandbox passes `selfcheck` and the escape suite |
| Ubuntu 22.04 on GitHub's machines (x86_64, arm64; kernel 6.8) | Sandbox passes `selfcheck` and the escape suite |
| Ubuntu 26.04 on GitHub's machines (x86_64) | Sandbox passes `selfcheck` and the escape suite |
| Ubuntu 24.04 on a server (x86_64; Ubuntu's own kernel 6.8) | Sandbox passes `selfcheck` and the escape suite |
| Ubuntu on a desktop, and Ubuntu 22.04 on a server | Untested |
| Ubuntu 22.04 with 5.15 kernel | Refuses with exit 71, on the real kernel in a virtual machine |
| Other Linux distributions | Untested |
| WSL2 | Untested |
| Claude Code 2.1.191 inside `stanch run`, on macOS 27.2.1 (arm64) | Passes `tests/agents/claude-code.sh` with a real model |
| Claude Code 2.1.191 using a server behind `stanch mcp`, on macOS 27.2.1 (arm64) | Passes the same test with a real model |
| Claude Code on Linux; Codex, OpenCode, Gemini CLI | Untested |

---

## 11. Decisions

All recommendations were approved on 2026-12-24, with one condition on D9.

| ID | Question | Recommendation |
|---|---|---|
| **D1** | Keep the "mathematically proves" claim? | **No.** Use the wording in section 1 |
| **D2** | Add `verify --repo` so CI confirms the receipt matches the code? | **Yes.** Without it, the gate can be bypassed with any valid receipt |
| **D3** | Add `public_key` to the receipt? | **Yes.** Offline verification needs it |
| **D4** | How should agents access their home-directory state? | Strict default, with tested opt-in example policies |
| **D5** | Default network mode? | `none` |
| **D6** | Filter environment variables? | **Yes.** Pass a basic set; everything else is opt-in |
| **D7** | Also write-protect editor and agent config (`.vscode/`, `.idea/`, `.mcp.json`, `.claude/settings*.json`)? | **Yes** |
| **D8** | Is the workspace read-only for MCP servers? | **Yes.** Servers that edit files will not work in v1 |
| **D9** | How to count refusals on Linux? | Option A, starting with a prototype in M3. **Condition:** report the wall-clock overhead on `npm install` and on a compile. If it exceeds about 25%, reconsider: make counting opt-in, or record null on kernels before Landlock ABI 7 |
| **D10** | Minimum Landlock version? | ABI 3, which excludes Ubuntu 22.04's original kernel |
| **D11** | Start CI in Milestone 1 instead of Milestone 5? | **Yes.** Each milestone is then approved on test evidence |
| **R7** | macOS cannot give an exact refusal count (found in M2). What should the receipt say? | **Approved:** `refusal_count` is null on macOS, and the new `refusal_count_min` holds a minimum |
| **R11** | Counting on Linux costs 11% to 33% and stops debuggers (found in M3). When should it run? | **Approved:** only with `--count-refusals`. Otherwise both fields are null. Never a partial number |
| **R13** | Linux cannot refuse a protected name created deep in the workspace. What should happen? | **Approved, strict:** rename it after the run and withhold the receipt, with exit 70 |
| **R17** | May `stanch mcp` take `--policy`? | **Approved:** for named environment variables and extra read-only paths. Nothing becomes writable |
| **R20** | On macOS under `--net-allow`, may confined programs use the system's certificate service? | **No,** and no option opens it in v1. Apple's `curl` and Git can therefore fail to verify some sites |
| **R34** | Which Git may Stanch run? | **Approved:** only one from a system folder, with a `PATH` of system folders only for its helpers. Otherwise refuse |
| **R35** | Release while the code scanner has an open alert? | **No.** Fix it, or dismiss it with a written reason |
| **R41** | Clients kill `stanch mcp` before it can write its receipt. What should happen? | **Approved:** a second process survives, stops the server and writes the receipt, with a hard limit of 5 seconds. `stanch run` is unchanged |
| **R53** | Several common ancestors, policy paths through links, and files that Git waits for | **Refuse** each of them |
| **R54** | What may `.stanch/` hold? | Only valid receipts, by a trusted key if any is named |
| **R55** | Is the refusal count on Linux exact? | It counts a fixed list of operations, and is no longer called exact |
| **R56** | Is the receipt of a failed command valid? | **Yes,** and `verify` says that the command failed |
| **R58** | Which policy files are refused? | Every one that a command could change. Inside a repository, only a `stanch.toml` at the top is accepted |
| **D12** | Require independent code review before merging? | Yes, once there is a second maintainer. Until then, require all automated checks |

The licence is **Apache-2.0**, chosen for its explicit patent grant.

---

## 12. Milestones and prerequisites

| Milestone | Done when | Needs from you |
|---|---|---|
| **M0** Design | This document is approved | Review |
| **M1** Core and crypto | Receipts sign, verify and chain; the every-byte tamper test and Git tests pass on Linux; `make ci` passes | A C compiler, `make` and `libssl-dev` on this machine. Optional: approval to create `Zarqnix/stanch`, so hosted CI can run |
| **M2** macOS | `selfcheck` and the escape suite pass, and the refusal minimum is never above the true number **[R7]** | **A Mac, or approval to use GitHub's macOS runners** |
| **M3** Linux | Escape suite and exit-71 tests pass; receipts from real runs verify both ways | `sudo` to install the AppArmor profile |
| **M4** Network and MCP | No traffic escapes `none`; allowlist and MCP tests pass | None |
| **M5** Release | Full CI matrix and a trial pre-release pass; action and tap CI pass | Approval for each repository, tag and release |

The macOS crypto backend was written on Linux and is tested on GitHub's macOS runners. `stanch mcp` and `--net-allow` arrived with Milestone 4.

---

## 13. Sources

- [Landlock kernel documentation](https://docs.kernel.org/userspace-api/landlock.html)
- [Ubuntu 24.04 release notes: user namespace restrictions](https://discourse.ubuntu.com/t/ubuntu-24-04-lts-noble-numbat-release-notes/39890)
- [seccomp_unotify(2)](https://man7.org/linux/man-pages/man2/seccomp_unotify.2.html): warns against using notification to enforce policy
- [Chromium: macOS sandbox debugging](https://chromium.googlesource.com/chromium/src/+show/HEAD/docs/mac/sandbox_debugging.md): reading Seatbelt denials from the log
- [Runner image release notes](https://newreleases.io/project/github/actions/runner-images/release/ubuntu22%2F20260804.255) and [retirement dates](https://agentdeals.dev/shutdowns/github-actions-2027-03-23-github-actions-ubuntu-22-04-runner-images-ubuntu-22-04-ubuntu-22-04-arm): third-party copies; confirm with GitHub before M5
- [GitHub-hosted runners](https://docs.github.com/en/actions/reference/runners/github-hosted-runners): labels and free use for public repositories
- [GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations): provenance and SLSA levels
- [RFC 8785: JSON Canonicalization Scheme](https://www.rfc-editor.org/rfc/rfc8785)
