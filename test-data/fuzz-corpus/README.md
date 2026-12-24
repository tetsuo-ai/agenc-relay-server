# Fuzz corpus

Seeds for the fuzz targets in `fuzz/fuzz_targets`, one directory per target.
`scripts/fuzz` starts every campaign from them. Seeds are public and synthetic:
never add a captured input that may hold a secret.

| Directory | Written by | Checked by |
| --- | --- | --- |
| `storage_codecs`, `backup_stream` | `crates/agenc-relay-storage/examples/fuzz-seeds.rs` | `crates/agenc-relay-storage/tests/storage/fuzz_seeds.rs` |
| `history_records` | the record types' own encoders | `crates/agenc-relay-storage/tests/storage/fuzz_seeds.rs` |
| all others | by hand, or copied from `test-data/vectors` | `crates/agenc-relay-server/tests/fuzz_seeds.rs` |

The first byte of a seed usually selects what the target does with the rest. In
`federation_object` it is the schema's index in `SCHEMA_REGISTRY`, so a schema
added or removed before it moves it; the test names the seed that has to change.
The inputs of `client_state`, `parse_render`, `tcp_framing` and `websocket`
steer a sequence of operations and have no format of their own.
