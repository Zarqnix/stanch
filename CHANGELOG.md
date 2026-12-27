# Changes

Stanch uses [semantic versioning](https://semver.org). Before 1.0, any release can change behaviour.

## 0.1.0-rc.4 (2026-12-27)

A pre-release. Use it for testing only. **Please do not use earlier versions.**

**Security fixes.** A review before the release found these faults. All versions up to 0.1.0-rc.3 have them.

- **The merge gate could be tricked.** With several common ancestors between a branch and its base, `verify --base` looked at only one. Someone without a trusted key could reuse another person's receipt to undo work on the base, and the usual diff did not show it. Such histories are now refused, and so are shallow clones.
- **A policy path could be replaced.** If a policy let a command write to a folder inside another repository, an earlier run there could replace that folder by a link to the home directory, and the next run could write there. Policy paths that go through a link are now refused, unless the link belongs to the system. For a tool whose settings folder is a link, see DESIGN.md, section 4.3.
- **A command could loosen its own policy for the next run,** if the policy file was inside a repository under a name other than `stanch.toml`, or deeper down. Such files are now refused. Name the file `stanch.toml` and put it at the top of the repository, or keep it outside any repository.
- **Stanch could wait for ever** if a command left a pipe with a name that Git reads, such as `.gitignore`. Such files are now refused, and Git commands have a time limit.
- **Files could hide in `.stanch/`,** which the hash does not cover. Everything added there must now be a valid receipt, signed by a trusted key if any is named. Damaged commits that hide files from Git's own search are refused.

**For merge gates:** compare with the newest commit of the base branch, and require branches to be up to date before merging. A receipt that is valid for an older base can undo work that was merged since. The README now says so.

**Also changed**

- `verify` prints a line `outcome`, which says whether the command failed. The receipt of a failed command is still valid.
- `stanch run` writes its receipt and returns the right exit code even if nobody reads its messages any more.
- On Linux, `--count-refusals` counts more kinds of refusals: messages to a network address, changes through an open file, and 32-bit system calls. The number is no longer called exact.

**Not tested:** as for 0.1.0-rc.3. Nobody independent has reviewed the code.

## 0.1.0-rc.3 (2026-12-26)

A pre-release. Use it for testing only.

- **`stanch mcp` leaves a receipt even if its client kills it.** Claude Code gives its MCP servers about half a second to end. On macOS, Stanch needs longer, so none of these runs had a receipt. A second process now stops the server and writes it. That process never lives longer than 5 seconds after the client has gone.
- **First test with a real AI agent:** Claude Code 2.1.191, with a real model, passes all checks inside `stanch run` on macOS 27.2.1 (Apple silicon). It fixed a bug and committed the fix, and everything outside its limits was refused.
- **Confirmed:** the protection against planted libraries on macOS works on a Mac with System Integrity Protection on.
- **Tested on** more systems since the security fix in 0.1.0-rc.2: GitHub's macOS 26 (Apple silicon) and Ubuntu 26.04 machines and an Ubuntu 24.04 server (both x86_64). On macOS 27, `selfcheck` and the planted-program tests passed.

**Not tested:** Claude Code with a server behind `stanch mcp` and a real model, Claude Code on Linux, any other AI agent, Linux desktop installations, other Linux distributions, and WSL2. Nobody independent has reviewed the code.

Everything else is as described for 0.1.0-rc.2 below, with the same known limits.

## 0.1.0-rc.2 (2026-12-26)

The first published pre-release, to try the release process itself. Use it for testing only.

**Security fix.** The tag `v0.1.0-rc.1` was never published, because of a way out of the sandbox that was found before its approval. It also affects every earlier build from source:

- Stanch started the first `git` on `PATH`. If a folder that a command could write to came first, such as a virtual environment in the project, the command could leave a `git` there. A later `stanch run`, `mcp`, `verify` or `selfcheck` then ran it outside the sandbox. During a single run, it could make Stanch sign a wrong code fingerprint.
- An empty part in `LD_LIBRARY_PATH`, or a project folder in it, could make Stanch load a planted library.

A third fault was in macOS receipts. When several Stanch commands ran at the same time, a receipt could claim more refused operations than there were, because the system log returned some of them twice. What was blocked did not change. Each event now counts once.

Stanch now uses only a Git from a system folder, and gives it a `PATH` of system folders only, so that helpers such as `git-lfs` cannot be replaced either. Without such a Git it refuses to run. On Linux it loads the system's own libraries first. On macOS it is signed so that the system ignores `DYLD_*`, but that part is not confirmed yet: it needs System Integrity Protection, which GitHub's test machines have switched off.

- **`stanch run`** confines a command to its workspace and signs a receipt of the run.
  - macOS: Seatbelt.
  - Linux: namespaces, Landlock and seccomp. It needs Linux 6.2 or later, and on Ubuntu 24.04 the installed AppArmor profile.
- **`stanch mcp`** runs an MCP server with a read-only workspace. Each run gets its own receipt.
- **Network:** none by default. `--net-allow` limits a command to named hosts, over HTTPS. `--net=allow` opens the network.
- **`stanch verify`** checks a receipt offline: its signature, its signer, its chain, and that it matches the code.
- **`stanch selfcheck`** tests the sandbox on the computer it runs on.
- **Exit code 71:** Stanch never runs a command that it cannot confine.

**Tested on** macOS 15 (Intel and Apple silicon) and GitHub's Ubuntu 22.04 and 24.04 machines (x86_64 and arm64). The code before the security fix also passed on macOS 26 and 27 (Apple silicon), GitHub's Ubuntu 26.04 machine (x86_64) and one Ubuntu 24.04 server (x86_64).

**Not tested:** any AI agent with a real model, Linux desktop installations, other Linux distributions, and WSL2. `tests/agents/claude-code.sh` runs Claude Code and a real MCP server, but no result from a real model is recorded yet. Nobody independent has reviewed the code.

**Known limits** are listed in [DESIGN.md](DESIGN.md). The main ones:

- A receipt is a statement by whoever holds the signing key. It is tamper-evident, not proof that the machine was honest.
- macOS receipts give a minimum number of refused operations. Linux counts them only with `--count-refusals`, and does not count looking a file up.
- On macOS under `--net-allow`, Apple's `curl` and Git cannot verify the certificates of some sites.
- On Linux, a protected name created deep in the workspace is renamed after the run, and that run gets no receipt.
- A folder that a command can write to should not be on your `PATH`. Stanch no longer uses it, but your own shell does, and would run what a command left there.
