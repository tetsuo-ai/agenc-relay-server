# Test data

Everything here is public, synthetic and small.

- `vectors/`: golden vectors with fixed expected bytes. See `vectors/README.md`.
- `transcripts/`: exact exchanges of one client connection. See
  `transcripts/README.md`.
- `fuzz-corpus/`: seeds for each target in `fuzz/fuzz_targets/`. See
  `fuzz-corpus/README.md`.

Unit tests live beside the module they test, or in its `tests/` directory.
Black-box and cross-crate tests live in the `tests/` directory of each crate.
