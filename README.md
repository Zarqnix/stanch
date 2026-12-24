# Stanch

Stanch runs AI coding agents inside an operating-system sandbox, and signs a receipt of each run that CI can check offline.

> **Early development, with no release yet.** `stanch run` works on macOS. On Linux it always refuses with exit code 71, because that sandbox does not exist yet. `stanch mcp` refuses everywhere. Receipts can be verified on both.

## Status

| Part | Status |
|---|---|
| Receipt signing, verification, chaining and Git binding | Passes its tests on Ubuntu 22.04 and 24.04 (x86_64, arm64) and macOS 15 (Apple silicon, Intel) |
| Sandbox: macOS Seatbelt | Passes its tests on macOS 15 (Intel, Apple silicon) and macOS 27 (Apple silicon) |
| Sandbox: Linux namespaces and Landlock | Milestone 3 |
| Network rules and MCP servers | Milestone 4 |
| Releases, GitHub Action and Homebrew | Milestone 5 |

**No AI agent has been tested yet**, including Claude Code, Codex, OpenCode and Gemini CLI. Other macOS versions, other Linux distributions and WSL2 are untested too.

## Build

You need a C11 compiler, GNU make, Git, and OpenSSL 3 headers on Linux.

```sh
sudo apt install build-essential libssl-dev git   # Ubuntu
make
build/stanch --version
```

On macOS, run `xcode-select --install` first, then `make`.

## Run a command (macOS)

```sh
stanch selfcheck                # about a minute: does the sandbox work on this Mac?
stanch run -- make test         # run in the current Git repository, with no network
stanch run --net=allow -- ...   # allow all network access
```

The command can read and write the repository, except `.env` files and files that make other tools run programs, such as `.git/config`, `.git/hooks` and `.vscode/`. It cannot read the rest of your home directory. A policy file (`--policy`) can add paths and environment variables: see [DESIGN.md](DESIGN.md), section 4.3.

Some things do not work inside:

- `git init`, `git clone` into the repository, `git config` and `git remote add`
- `open`, `osascript` and the keychain
- `--net-allow`, which is not finished and refuses to run

**Refusal counts are minimums on macOS.** The system can lose reports, so a receipt says "at least this many". Accounts without administrator rights get no count.

## Verify a receipt

```sh
stanch verify stanch_receipt.json --allowed-key-id <id> --repo . --base origin/main
```

| Option | What it adds |
|---|---|
| `--allowed-key-id` | The receipt was signed by a key you trust. Can be repeated |
| `--repo` | The code is exactly what Stanch saw when the run ended |
| `--base` | Every commit since the branch left the base is covered by a receipt |
| `--chain-root` | The chain is intact back to a receipt you name |

**Use all of the first three in a merge gate.** Without them, `VALID` means only that the file has not changed since someone signed it.

The exit code is 0 for `VALID`, 1 for `INVALID`, 2 if something could not be read, and 64 for incorrect arguments.

## What a receipt does not prove

A receipt is a statement by whoever holds the signing key. It is tamper-evident, but a developer who controls both the machine and the key could sign a false one. See [DESIGN.md](DESIGN.md) for the threat model.

## Documents

- [DESIGN.md](DESIGN.md): architecture, threat model and milestones
- [docs/receipt-spec.md](docs/receipt-spec.md): receipt format, for writing other verifiers
- [CONTRIBUTING.md](CONTRIBUTING.md): building and testing
- [SECURITY.md](SECURITY.md): reporting a vulnerability

Licensed under [Apache-2.0](LICENSE).
