# Merge gate

A merge gate accepts a pull request only if a valid receipt, signed by a key you trust, covers its code. The receipt travels in the pull request as a committed `stanch_receipt.json`.

## Check a receipt

```sh
stanch verify stanch_receipt.json --allowed-key-id <id> --repo . --base origin/main
```

| Option | What it adds |
|---|---|
| `--allowed-key-id` | The receipt was signed by a key you trust. Can be repeated |
| `--repo` | The code is exactly what Stanch saw when the run ended. Only receipts were added to `.stanch/` since the commit that the run started from, or since the base if you name one |
| `--base` | Everything that the branch changes, compared with the base, is covered by receipts. Commits in between are not checked one by one |
| `--chain-root` | The chain is intact back to a receipt you name |

**Use the first three together,** with full commit IDs and a complete clone. Without them, `VALID` means only that the file has not changed since someone signed it.

`stanch verify stanch_receipt.json` prints the key ID. The exit code is 0 for `VALID`, 1 for `INVALID`, 2 if something could not be read, and 64 for wrong arguments.

## What `VALID` means

It says where the code came from. **It does not say that the command succeeded, or that the code is good.** The line `outcome` tells whether the command failed. The command, the network mode and the policy are shown as well, but do not decide.

## On GitHub

[Zarqnix/stanch-action](https://github.com/Zarqnix/stanch-action) runs this check on pull requests. It is not released yet: it comes with Stanch 0.1.0.

Three settings make the gate count:

1. **Require the check in a ruleset.** A pull request can edit its own workflow, so protect `.github/` with CODEOWNERS too.
2. **Turn on "Require branches to be up to date before merging".** The answer holds only for the base that was named. Otherwise a pull request that was checked against an older base can undo work that was merged since, although its receipt is valid and its diff does not show it.
3. **Name the keys you trust.** Without that, a receipt signed by anyone passes.

## When the base branch has moved

The old receipt no longer fits. Merge the base, and record a new run on top of it:

```sh
git merge origin/main
git reset --soft origin/main
stanch run -- <command>        # such as your tests
git add -A && git commit
```

If Git reports a conflict in `stanch_receipt.json`, keep either version: the new run replaces it. This turns the branch into one commit, so push it with `--force-with-lease`.

## Common reasons for `INVALID`

| Message | Cause |
|---|---|
| The code does not match the receipt | Edits after the run, files left uncommitted, or a merge or rebase |
| Commits between the base and the head are not covered by any receipt | Work that was not recorded, or a base that has moved |
| Several common ancestors | Merges in both directions between the branch and its base. It is then not clear what the branch changes. Bring it up to date as above |

A shallow clone is refused with exit code 2, because it lacks part of the history. In GitHub Actions, check out with `fetch-depth: 0`.
