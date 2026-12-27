# Contributing to Stanch

Thank you for helping. Bug reports, test reports from systems we have not tried, and patches are all welcome. Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

- **Found a way round the sandbox, or a receipt that should not be valid?** Report it [privately](SECURITY.md), not in an issue.
- **Tried Stanch on an untested system or agent?** Send a [test report](https://github.com/Zarqnix/stanch/issues/new/choose), whether it worked or not.
- **Planning a larger change?** Open an issue first, so that nobody works in vain. [DESIGN.md](DESIGN.md) explains the threat model and the decisions behind the current behaviour.

## Build

You need a C11 compiler, GNU make, Git and, on Linux, the OpenSSL 3 headers.

```sh
sudo apt install build-essential libssl-dev git   # Ubuntu
xcode-select --install                            # macOS
```

```sh
make
build/stanch --version
sudo make install       # needed on Ubuntu 24.04, where only an installed copy can create a sandbox
```

[Installing on Linux](docs/install-linux.md) explains why, and how to remove it again.

## Test

```sh
make test               # unit and integration tests
make ci                 # every check that one Linux machine can do, in parallel
```

`make ci` needs more tools. On Ubuntu 24.04:

```sh
sudo apt install clang clang-tidy clang-format shellcheck gcovr python3-cryptography
make install-lint-tools   # actionlint and zizmor, checked against pinned hashes
```

A missing tool is a failure, not a skip. Logs are in `build/ci-logs/`.

On Ubuntu 24.04, the sandbox tests need the installed copy. Without it they are skipped, and say so:

```sh
STANCH=/usr/local/bin/stanch NEED_SANDBOX=1 make test
```

| Target | What it does |
|---|---|
| `make asan` | The tests with AddressSanitizer and UndefinedBehaviorSanitizer |
| `make fuzz-smoke` | Each fuzzer for 20 seconds (`FUZZ_SECONDS=n` to change) |
| `make tidy` / `make analyze` | clang-tidy / GCC's static analyzer |
| `make coverage` | Coverage. Security-critical code must reach 90% of lines |
| `make lint` / `make format` | Check style and workflows / fix style |
| `make dist` | The release archive for this computer, in `dist/`. The same commit gives the same bytes |

## Rules

- **C11 with no compiler warnings.** `make format` sets the style.
- **Containment fails closed.** If something cannot be enforced, Stanch exits with 71 and runs nothing.
- **Each fix needs a test that fails without it.** Automatic retries for flaky tests are not allowed: a flaky security test is a bug.
- **No claims without a test.** A platform or agent counts as supported only after it has passed.
- **A change to the receipt format** must update [the specification](docs/receipt-spec.md) and the independent verifier in `tests/interop/receipt.py`.
- **GitHub Actions** are pinned to a full commit SHA. `pull_request_target` is not allowed.

## Pull requests

- Keep each one to a single topic, and say in the description why the change is needed.
- Write the first line of a commit message as an instruction, such as "Refuse shallow clones".
- Keep the history linear: rebase your branch instead of merging `main` into it.
- The check `ci-ok` must pass. It fails if any other check was skipped.

By contributing, you agree that your work is licensed under [Apache-2.0](LICENSE).
