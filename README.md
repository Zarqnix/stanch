# Stanch

Stanch runs AI coding agents inside an operating-system sandbox, and signs a receipt of each run that CI can check offline.

> **An early version.** Nobody independent has reviewed the code, and any release before 1.0 can change behaviour. Do not make Stanch your only protection. One AI agent has been tested inside so far: Claude Code, on one Mac.

## Status

| Part | Status |
|---|---|
| Receipt signing, verification, chaining and Git binding | Passes its tests on Ubuntu 22.04 and 24.04 (x86_64, arm64) and macOS 15 (Apple silicon, Intel) |
| Sandbox: macOS Seatbelt | Passes its tests on macOS 15 (Intel, Apple silicon), macOS 26 and macOS 27 (Apple silicon) |
| Sandbox: Linux namespaces, Landlock and seccomp | Passes its tests on GitHub's Ubuntu 22.04 and 24.04 machines (x86_64, arm64) and 26.04 (x86_64), and on one Ubuntu 24.04 server (x86_64) |
| Host allowlist (`--net-allow`) and `stanch mcp` | Pass their tests on the same systems as the sandboxes |
| [Merge-gate action](https://github.com/Zarqnix/stanch-action) | Passes its own tests. Each version of it pins one release of Stanch |

**Claude Code 2.1.191 passed its test inside `stanch run`** on macOS 27 with a real model: see `tests/agents/claude-code.sh`. It also passed with an MCP server behind `stanch mcp`. Claude Code on Linux, Codex, OpenCode and Gemini CLI are untested. The Linux sandbox has been tested on one Ubuntu 24.04 server besides GitHub's machines, and on no desktop installation. Other macOS versions, other Linux distributions and WSL2 are untested too.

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
stanch selfcheck
```

Download with `curl`, not with a browser: the macOS files are not notarized by Apple, so macOS blocks a copy that a browser has downloaded. On Ubuntu 22.04 you need its newer (HWE) kernel: see [docs/install-linux.md](docs/install-linux.md).

To check where a file was built, use a recent GitHub CLI: `gh attestation verify "$name.tar.gz" -R Zarqnix/stanch`.

## Build it yourself

You need a C11 compiler, GNU make, Git, and OpenSSL 3 headers on Linux.

```sh
sudo apt install build-essential libssl-dev git   # Ubuntu
make
build/stanch --version
```

On macOS, run `xcode-select --install` first, then `make`.

On Linux, install it: Ubuntu 24.04 lets only an installed copy create a sandbox. See [docs/install-linux.md](docs/install-linux.md).

```sh
sudo make install
```

## Run a command

```sh
stanch selfcheck                # does the sandbox work on this computer?
stanch run -- make test         # run in the current Git repository, with no network
stanch run --net=allow -- ...   # allow all network access
stanch run --net-allow api.example.com,git.example.com:8443 -- ...   # only these hosts
stanch mcp -- my-mcp-server     # a server on standard input and output, read-only workspace
```

**`--net-allow`** lets the command reach only the named hosts, over HTTPS, through a proxy that Stanch runs for the length of the command. A name without a port means port 443. Programs that ignore the usual proxy settings cannot connect at all, and plain `http://` is refused. An allowed host can still carry data out: the list narrows what a command can reach, and only `--net=none` closes it. 
**macOS: Apple's `curl` and Git under `--net-allow`.** A confined program cannot use the system's certificate service, and no option opens it, because that service would be a way round the list. Apple's `curl`, and Git through it, need the service for sites whose certificate authority is missing from the list that ships with macOS. For those sites they report a certificate error, although the connection itself is allowed. Programs with their own list, such as Node.js and Python, are not affected. `--net=allow` has no such limit.

**`stanch mcp`** gives a server a read-only workspace and a private temporary folder. Each run writes its receipt to `.stanch/mcp/`, even if the client kills the server without waiting, as Claude Code does. With `--policy`, a server can be given named environment variables, such as an API token, and more paths to read. It cannot be given anything to write.

The command can read and write the repository, except `.env` files and files that make other tools run programs, such as `.git/config`, `.git/hooks` and `.vscode/`. It cannot read the rest of your home directory. A policy file (`--policy`) can add paths and environment variables: see [DESIGN.md](DESIGN.md), section 4.3. Name it `stanch.toml` and keep it at the top of the repository, or keep it outside any repository. Elsewhere, a command could change it for the next run, so Stanch refuses it.

**Keep project folders off your `PATH` where you can.** A command can leave programs in a folder that it may write to, such as `.venv/bin` or `node_modules/.bin`. Stanch never uses those folders for its own Git, but your shell does. Git, and helpers such as `git-lfs`, must be installed in a system folder like `/usr/bin` or Homebrew's.

Some things do not work inside:

- `git init`, `git clone` into the repository, `git config` and `git remote add`
- macOS: `open`, `osascript` and the keychain
- Linux: `sudo`, anything in `/home`, `/run`, `/sys` or `/var`, and processes left running in the background

**Refusal counts**

- **macOS:** a minimum. The system can lose reports, so a receipt says "at least this many". Accounts without administrator rights get no count.
- **Linux:** not counted unless you add `--count-refusals`, which counts every refused operation of the kinds that [DESIGN.md](DESIGN.md), section 6.3, lists. Merely looking a file up is not one of them, so an attempt that ends there is blocked but not counted. It made commands 11% to 33% slower in tests, and `gdb`, `strace` and AddressSanitizer's leak check do not work while it is on. On macOS the option changes nothing.

**On Linux, some protected names can only be dealt with afterwards.** If a command creates `.vscode`, `.git` or a similar name deep inside the repository, Stanch renames it to `<name>.stanch-blocked` when the run ends, tells you, and writes no receipt for that run (exit code 70).

## Claude Code

```sh
cd my-repository
/path/to/stanch/examples/claude-code.sh
```

It asks for a token from `claude setup-token` or an API key, because your normal login is out of reach inside. Claude Code can then change this repository and reach Anthropic, and nothing else. `git push` does not work inside, so push afterwards. For package downloads, name the host: `ALLOW_HOSTS=registry.npmjs.org examples/claude-code.sh`.

## Verify a receipt

```sh
stanch verify stanch_receipt.json --allowed-key-id <id> --repo . --base origin/main
```

| Option | What it adds |
|---|---|
| `--allowed-key-id` | The receipt was signed by a key you trust. Can be repeated |
| `--repo` | The code is exactly what Stanch saw when the run ended. Only receipts were added to `.stanch/` since the commit that the run started from, or since the base if you name one |
| `--base` | Everything that the branch changes, compared with the base, is covered by receipts. Commits in between are not checked one by one |
| `--chain-root` | The chain is intact back to a receipt you name |

**Use all of the first three in a merge gate,** with full commit IDs and a complete clone. Without them, `VALID` means only that the file has not changed since someone signed it.

**`VALID` does not mean that the command succeeded,** or that the code is good. It says where the code came from. The line `outcome` tells whether the command failed. The command, the network mode and the policy are shown as well, but do not decide.

**The answer holds only for the base you name.** When the base branch moves, check again with its newest commit. On GitHub, turn on "Require branches to be up to date before merging" for this check. Otherwise a pull request can undo work that was merged in the meantime, although its receipt is valid and its diff does not show it.

After you bring a branch up to date, its old receipt no longer fits. Record a new run:

```sh
git merge origin/main
git reset --soft origin/main
stanch run -- <command>        # such as your tests
git add -A && git commit
```

If Git reports a conflict in `stanch_receipt.json`, keep either version: the new run replaces it.

If the base and the branch have several nearest common ancestors, after merges in both directions, the answer is `INVALID`: it is then not clear what the branch changes.

The exit code is 0 for `VALID`, 1 for `INVALID`, 2 if something could not be read, and 64 for incorrect arguments.

## What a receipt does not prove

A receipt is a statement by whoever holds the signing key. It is tamper-evident, but a developer who controls both the machine and the key could sign a false one. See [DESIGN.md](DESIGN.md) for the threat model.

## Documents

- [DESIGN.md](DESIGN.md): architecture, threat model and milestones
- [docs/receipt-spec.md](docs/receipt-spec.md): receipt format, for writing other verifiers
- [CONTRIBUTING.md](CONTRIBUTING.md): building and testing
- [SECURITY.md](SECURITY.md): reporting a vulnerability

Licensed under [Apache-2.0](LICENSE).
