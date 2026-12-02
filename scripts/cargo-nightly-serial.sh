#!/usr/bin/env bash
# Keep the pre-v5 Dalek graph on RustSec's supported nightly backend. cargo-fuzz
# appends ordinary RUSTFLAGS to its sanitizer flags. Encoded flags take precedence.
set -euo pipefail
unset CARGO_ENCODED_RUSTFLAGS
export RUSTFLAGS="${RUSTFLAGS:+$RUSTFLAGS }"'--cfg=curve25519_dalek_backend="serial"'
exec cargo +nightly-2026-08-24 "$@"
