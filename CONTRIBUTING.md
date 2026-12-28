# Contributing

1. Keep a change in the crate that owns the behaviour, and keep unrelated cleanup out of it.
2. Add tests with the change, including invalid input and limits.
3. Run `scripts/check`, or the checks that the change can affect:

| Check | Command |
| --- | --- |
| Formatting | `scripts/check format` |
| Clippy, warnings are errors | `scripts/check lint` |
| The crates that clients share build for a browser | `scripts/check browser` |
| Generated code matches `protocol/` | `scripts/check generated` |
| Tests | `scripts/check tests`, or `cargo nextest run -p <crate>` |
| The same tests with the optimised build | `scripts/check release` |
| Links in the documents, API documentation, doc tests | `scripts/check docs` |
| Licences, advisories, duplicate crates | `scripts/check dependencies` |
| systemd and Tor templates | `scripts/check deploy` |
| Fuzz targets, 10,000 runs each | `scripts/check fuzz` |

The checks need cargo-nextest, cargo-deny, cargo-audit, cargo-fuzz with the nightly toolchain named
in `fuzz/rust-toolchain.toml`, tor and systemd.

A change to a wire format, a stored format or a cryptographic use also changes the document that
describes it. Tests compare the names, numbers and examples in `docs/` with the code. Edit the files
in `protocol/` rather than generated Rust code, then run `python3 scripts/generate-registry.py`.

New dependencies need a reason in the pull request. Never log secrets, message text or network
addresses.

Report vulnerabilities through [SECURITY.md](SECURITY.md), not in an issue or pull request.
