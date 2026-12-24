# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue.

Useful details are the Stanch version, the operating system and kernel version, and the steps to reproduce the problem.

## Supported versions

There are no releases yet. Until version 1.0, only the latest release will receive fixes.

## In scope

- Any way for a sandboxed command to get past its policy
- Any case where Stanch runs a command without full containment
- A receipt that verifies although it was changed, or although it does not match the code
- Exposure of the signing key

[DESIGN.md](DESIGN.md) lists the known limits, such as data sent through a host the user has allowed.
