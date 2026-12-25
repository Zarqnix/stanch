# Milestone 4 review: host allowlist and MCP servers

| | |
|---|---|
| Status | **Approved on 2026-12-25**, with R17 included. See section 7 |
| Date | 2026-12-25 |
| Branch | [`m4-network-mcp`](https://github.com/Zarqnix/stanch/tree/m4-network-mcp), not merged into `main` |
| Tested on | GitHub's Ubuntu 22.04 and 24.04 machines (x86_64, arm64) and macOS 15 machines (Intel, Apple silicon) |
| Also tested on | Your Mac (macOS 27, Apple silicon), after this report was first written: every Stanch suite passed |
| Not tested on | Any Linux desktop or server, and any real AI agent or MCP server. See section 4 |
| Design | [DESIGN.md](../DESIGN.md), sections 4.2 and 7 |
| CI | [Runs for this branch](https://github.com/Zarqnix/stanch/actions?query=branch%3Am4-network-mcp). I ask for approval only when every job has passed on its last commit |

**Summary:** `--net-allow` now limits a command to named hosts through a proxy that Stanch runs for the length of the command, and `stanch mcp` runs a server with a read-only workspace and its own receipts. Milestone 3, with the stricter R13 rule, is on `main` at `4219546`.

---

## 1. Your requirements

| Requirement | Result |
|---|---|
| `--net=none`: no traffic escapes | **Pass.** TCP, UDP and local services are blocked on both platforms. On Linux the tests also cover IPv6, abstract sockets and unusual socket types |
| `--net-allow <host,...>` | **Built and passing** on Linux and macOS. See section 2 |
| `stanch mcp` | **Built and passing** on Linux and macOS. See section 3 |
| R13, strict | **Done, and on `main`.** A run that plants a protected name gets no receipt and exits with 70. `selfcheck` tests it |

---

## 2. The host allowlist

**How it works.** The command can reach one thing on the network: a proxy that Stanch starts for that run. The proxy carries HTTPS tunnels to the hosts and ports on the list and refuses everything else, printing the name of each host it turns down.

| Check | Result |
|---|---|
| A host that is not on the list, another port of a listed host, a lookalike name | Refused |
| A direct connection that ignores the proxy, by name or by address, over TCP or UDP | Fails on both platforms |
| A listed name that leads to this computer (`localhost`) | Refused: not a public address |
| A cloud metadata address, and a malformed request | Refused |
| Plain `http://` | Refused |
| A listed host (`example.com`), from `curl` and from Python, by option and by policy file | Works |
| The proxy after the run | Gone |
| Linux with `--count-refusals` | A host that the proxy turned down counts as one refusal |

- **The proxy is a separate, confined process.** It holds no signing key and none of your environment, and it cannot write anything. It reads requests from the confined command, so a flaw in it should lead nowhere.
- **Its rules are tested without a network too:** 17 malformed requests, 29 addresses that must be refused and 11 that must not, in unit tests, and its request reader is fuzzed.

**Two bugs that the tests caught**

1. **The network stayed open on Linux.** In the first version, the Linux sandbox kept the host's whole network under `--net-allow`, so a program could connect directly and skip the proxy. The test "a direct connection must fail" found it on its first run. It is fixed, and the helper now refuses to start if a proxy is asked for while the network is open.
2. **Runs that ended at the same moment could lose a receipt.** While one run wrote its receipt into `.stanch/`, another that was hashing the workspace could fail in Git and end with exit 70 and no receipt. The MCP test with three servers at once hit this on one machine of eight. I reproduced it here: 7 of 60 runs failed before the fix and 0 of 60 after. Hashing now skips the receipt folders, which the hash leaves out anyway, and a test repeats the situation 40 times.

**After both fixes,** I ran the allowlist, MCP and Git suites side by side 12 times on each of five machine types: four Linux and the Intel Mac. None of the 180 runs failed. **Correction:** this report first said that the nightly checks repeat them. They were set up to, but GitHub rejected that workflow, so they did not run until Milestone 5 repaired it.

---

## 3. `stanch mcp`

| Check | Result |
|---|---|
| Standard output carries only the server's answers | Pass. Stanch writes to standard error |
| The workspace can be read but not written; `.env` cannot be read | Pass |
| A private temporary folder is writable | Pass |
| The caller's environment does not reach the server | Pass |
| Each run writes a valid receipt to `.stanch/mcp/` | Pass, also with three servers at once |
| The agent's own `stanch_receipt.json` is not replaced | Pass |
| A merge gate accepts a repository that contains MCP receipts | Pass |
| The server's exit code is passed on, and the server ends when its input ends | Pass |

---

## 4. Limits to know about

1. **No real agent or MCP server has been tested.** I have no model API key here. The allowlist was tested with `curl` and Python against `example.com`, and MCP with a stand-in server.
2. **`stanch mcp` took no `--policy`** when this report was written. **Decided in R17:** it now takes one, for named environment variables and extra paths to read. A policy that makes anything writable is refused.
3. **Only HTTPS tunnels are carried.** Programs that ignore proxy settings cannot connect at all. That includes SSH, so Git needs HTTPS remotes. Node.js follows the settings from version 24.
4. **An allowed host can still carry data out.** The list narrows what a command can reach. Only `--net=none` closes it.
5. **On macOS, Apple's `curl` and Git may fail to verify some sites under `--net-allow`.** A confined program cannot ask the system's certificate service, which Apple's `curl` uses for sites whose certificate authority is missing from the list that ships with macOS. On GitHub's Apple silicon Mac, `curl` could not verify `example.com` inside the sandbox, although the tunnel worked and Python verified the same site. On the Intel Mac it could. I have not opened the service, because it fetches data from the network for whoever asks, which would be a way round the list. **Decided in R20:** it stays closed, with no option to open it in v1.
6. **On macOS, other programs on the same Mac can use the proxy's port** during the run. They gain nothing, since they are not confined anyway.
7. **If the client kills `stanch mcp` with `SIGKILL`,** no receipt is written. On Linux every process still ends. On macOS I have not tested what the server does then.
8. **The proxy carries at most 128 connections at once.** Further ones wait.
9. **One test needs the internet:** the check that a listed host works. Without a connection it is reported as not run, except in CI, where that is a failure. Its first version used `api.github.com` and failed on some of GitHub's machines, for two reasons outside Stanch: GitHub's API answered 403 once its request limit for a shared address was used up, and on some machines that name led to `127.0.0.2`, an address of the machine itself, which the proxy refused as designed. I do not know why those machines answer that way. The test now uses `example.com` and checks that the tunnel carries an answer, not what the site says or whether `curl` can verify it.
10. **Still not tested on a Linux desktop or server,** for the reason given in the Milestone 3 review.

---

## 5. Changes from the approved design

| Change | Reason |
|---|---|
| The proxy runs as its own confined process, not inside Stanch's main process | The main process holds the signing key, and the proxy reads input from the confined command |
| On Linux, the link to the proxy is a port opened inside the sandbox's empty network and handed out | It needs no privileges and no bridge device |
| Refusals by the proxy are added to the refusal count | They are refused operations too |
| MCP shares its code with `stanch run` | The two differ only in the workspace and the receipt's place |
| An MCP receipt has no `git_diff_sha256` | A server cannot change the read-only workspace, and an agent may be changing it while the server ends. The agent's own receipt covers the code |

---

## 6. Check it yourself

On your Mac:

```sh
cd ~/stanch-m2 && git fetch && git switch m4-network-mcp && git pull
make -s && make -s build/mkreceipt
tests/integration/test_net.sh
tests/integration/test_mcp.sh
build/stanch run --net-allow example.com -- curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
```

The first two should end with `ok   test_net: 15 checks` and `ok   test_mcp: 8 checks`. The last prints `200`, or a certificate error if your Mac's `curl` needs the certificate service for that site (limit 5 in section 4).

---

## 7. Decisions

All five were approved on 2026-12-25. R17 is built and tested. For R20 the service stays closed.

| ID | Decision | My recommendation |
|---|---|---|
| **R16** | Approve Milestone 4 | Approve, once CI is green on the last commit |
| **R17** | Let `stanch mcp` take `--policy`, so that a server can be given named environment variables and extra folders? The workspace stays read-only | Yes. Without it, servers that need a token cannot be used |
| **R20** | On macOS under `--net-allow`, may confined programs use the system's certificate service? | No, as now. Opening it would let a program reach hosts that are not on the list. If Apple's `curl` and Git matter to you there, a policy option could allow it for those who accept that |
| **R18** | Move `main` forward to this branch, once `ci-ok` is green | Approve, as before |
| **R19** | Start Milestone 5 on a new branch: the release workflow, the files for `Zarqnix/stanch-action` and `Zarqnix/homebrew-tap`, and the release notes | Approve. I will build what needs no outside action first, and ask you separately before creating either repository, pushing any tag or publishing any release |
