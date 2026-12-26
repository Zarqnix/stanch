# Changes

Stanch uses [semantic versioning](https://semver.org). Before 1.0, any release can change behaviour.

## 0.1.0 (not released)

The first release. Before 1.0, any release can change behaviour. The program is the same as 0.1.0-rc.3.

**Please read this first**

- **Nobody independent has reviewed the code.** Do not make Stanch your only protection.
- Real use found faults that the tests had missed, up to the last pre-release. More are likely. Please [report them privately](SECURITY.md).

**What it does**

- **`stanch run`** confines a command, such as an AI coding agent, to its repository, and signs a receipt of the run. By default the command has no network.
- **`stanch mcp`** runs an MCP server with a read-only workspace. It leaves a receipt even if its client kills it.
- **`--net-allow`** limits a command to named hosts, over HTTPS.
- **`stanch verify`** checks a receipt offline: its signature, its signer, its chain, and that it matches the code.
- **`stanch selfcheck`** tests the sandbox on the computer it runs on.
- **`examples/claude-code.sh`** starts Claude Code inside Stanch.

**Tested on** macOS 15, 26 and 27, Ubuntu 22.04, 24.04 and 26.04, and with Claude Code on macOS. The exact list, with everything that is untested, is in [DESIGN.md](DESIGN.md), section 10.

**Not tested:** Claude Code on Linux with a real model, any other AI agent, Linux desktop installations, other Linux distributions, and WSL2.

**Known limits:** see 0.1.0-rc.2 below, and [DESIGN.md](DESIGN.md).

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
