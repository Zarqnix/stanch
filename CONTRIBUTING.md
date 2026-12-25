# Contributing

## Set up on Ubuntu 24.04

```sh
sudo apt install build-essential libssl-dev git clang clang-tidy clang-format \
    shellcheck gcovr python3-cryptography
make install-lint-tools   # actionlint and zizmor, checked against pinned hashes
```

## Check your change

```sh
make ci
```

This runs every check that one Linux machine can do, in parallel. Logs are in `build/ci-logs/`. A missing tool is a failure, not a skip.

The Linux sandbox tests need an installed copy on Ubuntu 24.04. Without one they are skipped, and say so:

```sh
sudo make install
STANCH=/usr/local/bin/stanch NEED_SANDBOX=1 make test
```

On macOS, install Apple's command line tools (`xcode-select --install`), then run `make test` and `build/stanch selfcheck`.

| Target | What it does |
|---|---|
| `make test` | Unit and integration tests |
| `make asan` | The same tests with AddressSanitizer and UndefinedBehaviorSanitizer |
| `make fuzz-smoke` | Each fuzzer for 20 seconds (`FUZZ_SECONDS=n` to change) |
| `make tidy` / `make analyze` | clang-tidy / GCC's static analyzer |
| `make coverage` | Coverage. Security-critical code must reach 90% of lines |
| `make lint` / `make format` | Check style and workflows / fix style |
| `make dist` | The release archive for this computer, in `dist/`. The same commit gives the same bytes |

## Rules

- C11 with no compiler warnings.
- Containment fails closed. If something cannot be enforced, Stanch exits with 71.
- Add a test that fails without your change. Do not add automatic retries for flaky tests.
- Never claim support for a platform or agent that has not passed the tests.
- Pin GitHub Actions to a full commit SHA. `pull_request_target` is not allowed.
- A change to the receipt format must update `docs/receipt-spec.md` and `tests/interop/receipt.py`.
