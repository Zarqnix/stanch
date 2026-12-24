# Stanch

Stanch will run AI coding agents and local MCP servers inside an operating-system sandbox, and sign a receipt of each run that CI can check offline.

> **Early development. Stanch cannot run commands yet.** The sandbox does not exist, so `stanch run` and `stanch mcp` always refuse with exit code 71. Receipt verification works.

## Status

| Part | Status |
|---|---|
| Receipt signing, verification, chaining and Git binding | Passes its tests on Ubuntu 22.04 and 24.04 (x86_64, arm64) and macOS 15 (Apple silicon, Intel) |
| Sandbox: macOS Seatbelt | Milestone 2 |
| Sandbox: Linux namespaces and Landlock | Milestone 3 |
| Network rules and MCP servers | Milestone 4 |
| Releases, GitHub Action and Homebrew | Milestone 5 |

**No platform or agent is supported yet**, because the sandbox does not exist. WSL2 is untested.

## Build

You need a C11 compiler, GNU make, Git, and OpenSSL 3 headers on Linux.

```sh
sudo apt install build-essential libssl-dev git   # Ubuntu
make
build/stanch --version
```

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
