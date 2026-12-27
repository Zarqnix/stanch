# Stanch

**Run AI coding agents inside an operating-system sandbox, and get a signed receipt of each run that CI can check.**

[![CI](https://github.com/Zarqnix/stanch/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Zarqnix/stanch/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Zarqnix/stanch?include_prereleases&label=release)](https://github.com/Zarqnix/stanch/releases)
[![License](https://img.shields.io/github/license/Zarqnix/stanch)](LICENSE)

A coding agent runs commands with your rights. It can read your SSH keys, send files anywhere, and leave a Git hook that runs after it has gone. Stanch takes those rights away and keeps a record:

- **It confines the agent.** The agent can change the repository, but it cannot read `.env` files or the rest of your home directory, write anywhere else, or use the network, unless you allow it.
- **It fails closed.** If the operating system cannot enforce the sandbox, the command does not run. There is no fallback and no flag to skip it.
- **It signs what happened.** Each run leaves a receipt with the command, its exit code, and hashes of the policy and of the code changes. Anyone can check it offline.
- **It is small.** One program in C, using the sandbox that macOS and Linux already have. No daemon, no container and no cloud service.

> [!WARNING]
> **This is a pre-release.** Nobody independent has reviewed the code, and any release before 1.0 can change behaviour. Do not make Stanch your only protection.

## See it work

```console
$ stanch run -- sh -c 'cat ~/.ssh/id_ed25519'
stanch: workspace /home/dev/my-app, network none
cat: /home/dev/.ssh/id_ed25519: Permission denied
stanch: receipt written to /home/dev/my-app/stanch_receipt.json

$ stanch run -- sh -c 'echo x >>.git/hooks/pre-commit'
sh: 1: cannot create .git/hooks/pre-commit: Read-only file system

$ stanch run --net-allow example.com -- curl https://github.com
stanch: blocked a connection to github.com:443, which is not in the allowlist
```

This is what Stanch prints on Ubuntu 24.04. From the second example on, only the line that matters is shown.

## Install

For macOS and Ubuntu. Git must be installed in a system folder, such as `/usr/bin`, or with Homebrew.

```sh
version=0.1.0-rc.4
name=stanch-$version-$(uname -s | sed 's/Darwin/macos/; s/Linux/linux/')-$(uname -m | sed 's/aarch64/arm64/')
url=https://github.com/Zarqnix/stanch/releases/download/v$version
curl -fLO --connect-timeout 10 "$url/$name.tar.gz"
curl -fLO --connect-timeout 10 "$url/SHA256SUMS"
grep "$name" SHA256SUMS | shasum -a 256 -c     # must say OK
tar -xzf "$name.tar.gz"
sudo "$name/install.sh"
stanch selfcheck                               # does the sandbox work on this computer?
```

- **macOS:** download with `curl`, not with a browser. The files are not notarized by Apple, so macOS blocks a copy that a browser has downloaded.
- **Ubuntu 22.04:** Stanch needs the newer (HWE) kernel. See [Installing on Linux](docs/install-linux.md).
- **Where was it built?** `gh attestation verify "$name.tar.gz" -R Zarqnix/stanch` shows the commit and the workflow that made the file.

To build it yourself, see [CONTRIBUTING.md](CONTRIBUTING.md#build).

## Use

```sh
stanch run -- make test                              # in this repository, with no network
stanch run --net-allow api.example.com -- ./check.sh # only this host, over HTTPS
stanch mcp -- my-mcp-server                          # an MCP server, with a read-only workspace
stanch verify stanch_receipt.json                    # check a receipt
```

**With Claude Code,** a script sets everything up. It asks for a token from `claude setup-token` or an API key, because your normal login is out of reach inside:

```sh
cd my-repository
/path/to/stanch/examples/claude-code.sh
```

| Guide | What it covers |
|---|---|
| [Using Stanch](docs/usage.md) | Networks, MCP servers, policy files, agents, what does not work inside, and exit codes |
| [Merge gate](docs/merge-gate.md) | Accepting a pull request only with a valid receipt for its code |

## How it works

```text
  you ──► stanch run -- <agent>
            │
            ├─ builds the sandbox             macOS: Seatbelt
            │                                 Linux: namespaces, Landlock, seccomp
            ├─ tries to break out of it       any success: exit 71, nothing runs
            ├─ runs the agent inside
            ├─ stops every process it left
            └─ hashes the code changes, signs the receipt
                                                  │
  CI  ──► stanch verify ◄──── pull request ◄──────┘
```

The signing key stays outside the sandbox, where the agent cannot see it. [DESIGN.md](DESIGN.md) has the threat model, each layer, and the reasons behind the decisions.

## What a receipt proves

| Claim | Proven? |
|---|---|
| The receipt has not changed since it was signed | **Yes** |
| It was signed by a key that you trust | **Yes,** if you name the key |
| The code is what Stanch saw when the run ended | **Yes,** if you check it against the repository |
| The command succeeded, or the code is good | **No.** The receipt records the exit code, and it says where the code came from |
| The sandbox was really active | **No.** That is a statement by whoever holds the key. A developer who controls both the computer and the key could sign a false one |

## Where it has been tested

| System | Status |
|---|---|
| macOS 15 (Apple silicon, Intel), 26 and 27 (Apple silicon) | Passes the self-check and the escape tests |
| Ubuntu 22.04 and 24.04 (x86_64, arm64) and 26.04 (x86_64), on GitHub's machines | Passes the self-check and the escape tests |
| Ubuntu 24.04 on a server (x86_64) | Passes the self-check and the escape tests |
| Ubuntu 22.04 with its original 5.15 kernel | Refuses to run, as it should: the kernel is too old |
| Linux desktops, other distributions, WSL2 | Untested |
| Windows | Not supported |

| Agent | Status |
|---|---|
| Claude Code 2.1.191 on macOS 27 | Passes [its test](tests/agents/claude-code.sh) with a real model, alone and with an MCP server |
| Claude Code on Linux, Codex, OpenCode, Gemini CLI | Untested |

A row changes only when a recorded test has passed. If you try Stanch on something untested, please [send a report](https://github.com/Zarqnix/stanch/issues/new/choose).

## Documents

- [DESIGN.md](DESIGN.md): threat model, architecture and decisions
- [Receipt specification](docs/receipt-spec.md): enough to write a verifier in any language
- [Counting refused operations](docs/refusal-counting.md): what the numbers in a receipt mean, with measurements
- [CHANGELOG.md](CHANGELOG.md): what changed in each release

## Contributing and security

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build and test, and everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md). Please report a vulnerability [privately](SECURITY.md), not in a public issue.

Stanch is made by [Zarqnix](https://zarqnix.com) and licensed under [Apache-2.0](LICENSE).
