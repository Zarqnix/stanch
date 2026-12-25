# Stanch receipt check

A GitHub Action that checks the signed [Stanch](https://github.com/Zarqnix/stanch) receipt of a pull request. It fails unless the receipt is valid, was signed by a key you name, and matches the code in the pull request.

> **Not released yet.** This action pins no Stanch release, and refuses to run until it does.

```yaml
name: Stanch gate
on: pull_request
permissions:
  contents: read
jobs:
  receipt:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@<full commit SHA>
        with:
          ref: ${{ github.event.pull_request.head.sha }}  # the head, not GitHub's merge commit
          fetch-depth: 0                                   # the whole history
          persist-credentials: false
      - uses: Zarqnix/stanch-action@<full commit SHA>
        with:
          allowed-key-ids: <key ID of each developer or runner you trust>
```

The receipt travels in the pull request, as a committed `stanch_receipt.json`. Find a key ID with `stanch verify stanch_receipt.json`.

## What it does

1. Downloads the Stanch release pinned in `release.txt` and checks its SHA-256 **before** unpacking or running it.
2. Runs `stanch verify` with your key IDs, against the pull request's base and head commits.
3. Writes the result to the job summary.

## Make it count

- **A pull request can edit its own workflow.** Require this check through a repository ruleset or a required workflow, and protect `.github/` with CODEOWNERS.
- **Pin both actions to a full commit SHA.**
- **A receipt is a statement by whoever holds the key.** It shows that the code was not changed after the run. It cannot show that the developer's own machine was honest. See Stanch's design document.
