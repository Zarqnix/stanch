# Changes

Stanch uses [semantic versioning](https://semver.org). Before 1.0, any release can change behaviour.

## Unreleased

- **Tested on** two more systems: an Ubuntu 24.04 server with Ubuntu's own kernel (x86_64), and GitHub's Ubuntu 26.04 machine (x86_64).
- **Tests:** `tests/agents/claude-code.sh` runs the real Claude Code inside Stanch, and a real MCP server behind it. It needs an account, so CI does not run it. No result from a real model is recorded yet.

## 0.1.0-rc.1 (2026-12-25)

A pre-release, to try the release process itself. Use it for testing only.

- **`stanch run`** confines a command to its workspace and signs a receipt of the run.
  - macOS: Seatbelt.
  - Linux: namespaces, Landlock and seccomp. It needs Linux 6.2 or later, and on Ubuntu 24.04 the installed AppArmor profile.
- **`stanch mcp`** runs an MCP server with a read-only workspace. Each run gets its own receipt.
- **Network:** none by default. `--net-allow` limits a command to named hosts, over HTTPS. `--net=allow` opens the network.
- **`stanch verify`** checks a receipt offline: its signature, its signer, its chain, and that it matches the code.
- **`stanch selfcheck`** tests the sandbox on the computer it runs on.
- **Exit code 71:** Stanch never runs a command that it cannot confine.

**Tested on** macOS 15 (Intel and Apple silicon), macOS 26 and 27 (Apple silicon), and GitHub's Ubuntu 22.04 and 24.04 machines (x86_64 and arm64).

**Not tested:** any AI agent or real MCP server, Linux desktop or server installations, other Linux distributions, and WSL2.

**Known limits** are listed in [DESIGN.md](DESIGN.md). The main ones:

- A receipt is a statement by whoever holds the signing key. It is tamper-evident, not proof that the machine was honest.
- macOS receipts give a minimum number of refused operations. Linux counts them only with `--count-refusals`, and does not count looking a file up.
- On macOS under `--net-allow`, Apple's `curl` and Git cannot verify the certificates of some sites.
- On Linux, a protected name created deep in the workspace is renamed after the run, and that run gets no receipt.
