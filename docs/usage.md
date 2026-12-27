# Using Stanch

- [Run a command](#run-a-command)
- [Network](#network)
- [MCP servers](#mcp-servers)
- [AI agents](#ai-agents)
- [Policy file](#policy-file)
- [What does not work inside](#what-does-not-work-inside)
- [Refusal counts](#refusal-counts)
- [Exit codes](#exit-codes)

## Run a command

```sh
stanch run -- make test
```

Stanch prints which folder is the workspace: the top of the Git repository that you are in, or the current folder outside a repository. It refuses `/`, your home directory, and any folder that holds the signing key.

| | The command can |
|---|---|
| Read and write | The workspace, and a private temporary folder that is deleted afterwards |
| Read | The system's own folders, such as `/usr` and `/etc` |
| Not read | `.env` files, and the rest of your home directory, including `~/.ssh`, `~/.aws`, `~/.gnupg` and `~/.kube` |
| Not write | Files that make other tools run programs, such as `.git/config`, `.git/hooks`, `.vscode/` and `.mcp.json` |
| Not reach | The network, unless you [allow it](#network). The keychain, Docker, the SSH agent and other services on your computer |

Environment variables are filtered too. Only a basic set reaches the command, and a policy can add more.

The receipt is written to `stanch_receipt.json`. The first run creates a signing key in `~/.config/stanch` on Linux, or in `~/Library/Application Support/stanch` on macOS.

**On Linux, some protected names can only be dealt with afterwards.** If a command creates `.vscode`, `.git` or a similar name deep inside the repository, Stanch renames it to `<name>.stanch-blocked` when the run ends, tells you, and writes no receipt for that run (exit code 70).

**Keep project folders off your `PATH` where you can.** A command can leave programs in a folder that it may write to, such as `.venv/bin` or `node_modules/.bin`. Stanch never uses those folders for its own Git, but your shell does. Git, and helpers such as `git-lfs`, must be installed in a system folder like `/usr/bin` or Homebrew's.

## Network

| Option | What the command can reach |
|---|---|
| `--net=none` | Nothing. This is the default |
| `--net-allow api.example.com,git.example.com:8443` | Only these hosts, over HTTPS |
| `--net=allow` | Everything, including services on your own computer |

With `--net-allow`, Stanch runs a proxy for as long as the command runs. A name without a port means port 443. Programs that ignore the usual proxy settings cannot connect at all, and plain `http://` is refused.

**An allowed host can still carry data out.** The list narrows what a command can reach. Only `--net=none` closes it.

**Apple's `curl` and Git on macOS.** A confined program cannot use the system's certificate service, because that service would be a way round the list. Apple's `curl`, and Git through it, need the service for sites whose certificate authority is missing from the list that ships with macOS. For those sites they report a certificate error, although the connection itself is allowed. Programs with their own list, such as Node.js and Python, are not affected. `--net=allow` has no such limit.

## MCP servers

```sh
stanch mcp -- my-mcp-server
```

The server gets a read-only workspace and a private temporary folder, and talks over standard input and output as usual. In a client's settings, put `stanch` where the server's program was:

```json
{
  "mcpServers": {
    "files": { "command": "stanch", "args": ["mcp", "--", "my-mcp-server"] }
  }
}
```

- Each run writes its own receipt to `.stanch/mcp/`, even if the client kills the server without waiting, as Claude Code does.
- With `--policy`, a server can be given named environment variables, such as an API token, and more paths to read. It cannot be given anything to write.
- Servers started through `npx` or `uvx` normally download code, so they fail without a network. Install them first.

## AI agents

Agents need more than a repository: a folder for their own state, a login, and the address of their model. For Claude Code, [`examples/claude-code.sh`](../examples/claude-code.sh) sets this up:

```sh
cd my-repository
/path/to/stanch/examples/claude-code.sh
```

- It asks for a token from `claude setup-token` or an API key, because your normal login is out of reach inside. It does not save it.
- Claude Code can then change this repository and reach Anthropic, and nothing else.
- For package downloads, name the host: `ALLOW_HOSTS=registry.npmjs.org examples/claude-code.sh`.
- `git push` does not work inside, so push afterwards.

Other agents are untested. The script is a good start for your own policy.

## Policy file

```toml
# stanch.toml
[filesystem]
read  = ["~/.config/example-tool"]   # more paths to read
write = ["~/.example-agent"]         # more paths to write
allow_env_templates = [".env.example"]

[network]
mode  = "allowlist"                  # none | allow | allowlist
allow = ["api.example.com"]

[environment]
pass = ["EXAMPLE_API_KEY"]
```

```sh
stanch run --policy stanch.toml -- my-agent
```

- **Stanch reads a policy only when you name it,** and never looks for one itself. Unknown settings are errors.
- **Where to keep it:** as `stanch.toml` at the top of the repository, or outside any repository. Elsewhere, a command could change it for the next run, so Stanch refuses it.
- **Paths must not go through links,** except those that belong to the system. Stanch names the real path to write instead.
- **A policy cannot unlock** `~/.ssh` and the other protected paths.

[DESIGN.md](../DESIGN.md), section 4.3, has the details and the reasons.

## What does not work inside

- `git init`, `git clone` into the repository, `git config` and `git remote add`
- Commits inside a submodule or a linked worktree
- macOS: `open`, `osascript` and the keychain
- Linux: `sudo`, anything in `/home`, `/run`, `/sys` or `/var`, and processes left running in the background
- Programs that build their own sandbox, such as browsers
- Tools that keep a cache in your home directory, such as npm. Give them a folder in the repository instead, and let Git ignore it: `npm ci --cache .npm-cache`

## Refusal counts

A receipt can say how many operations were refused.

- **macOS:** a minimum. The system can lose reports, so a receipt says "at least this many". Accounts without administrator rights get no count.
- **Linux:** not counted unless you add `--count-refusals`. In tests it made commands 11% to 33% slower, and `gdb`, `strace` and AddressSanitizer's leak check do not work while it is on.

The protection is the same with and without counting. Ordinary tools cause refusals too, so a number above zero is no sign of an attack. See [Counting refused operations](refusal-counting.md).

## Exit codes

| Command | Code | Meaning |
|---|---|---|
| `run`, `mcp` | the command's own | It ended normally |
| | 128 + N | It was killed by signal N |
| any | 64 | Wrong arguments, or a policy that is not valid |
| | 70 | The command ran, but there is no receipt |
| | **71** | **No sandbox is possible here, so the command did not run** |
| | 126 / 127 | The command cannot be run / was not found |
| `verify` | 0 / 1 / 2 | `VALID` / `INVALID` / something could not be read |
| `selfcheck` | 0 / 1 / 71 | Passed / failed / not possible on this system |
