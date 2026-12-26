# Repository guidelines

`arcd` is a federated chat daemon in safe Rust. Read [README.md](README.md) for the map of the
crates and [CONTRIBUTING.md](CONTRIBUTING.md) for the checks.

## Rules

- `unsafe` is forbidden. Workspace lints deny `unwrap`, `expect`, `panic!`, unchecked indexing and
  unbounded channels. Return typed errors.
- `agenc-relay-domain` stays free of I/O, clocks and randomness.
- Every input has a limit and is rejected before memory is allocated for it. Every queue is bounded.
- State is committed before a reply or an event that depends on it is sent.
- Secrets live in types that erase themselves and do not implement `Debug`. Secrets, message text
  and network addresses never reach a log.
- Nothing has been released. Change formats directly: no migration code, no second parser, no
  version negotiation between builds.
- Comments and documents describe what the code does now, not its history.
- Name a test after the behaviour it proves. Tests run on ext4, XFS or tmpfs; set `TMPDIR` to
  choose.

## Working

- Build with the pinned toolchain. `scripts/check` runs everything; use single crates while you
  work.
- Protocol constants are generated from `protocol/` by `scripts/generate-registry.py`.
- Commit subjects are short and imperative, for example "Reject a second upgrade request".
