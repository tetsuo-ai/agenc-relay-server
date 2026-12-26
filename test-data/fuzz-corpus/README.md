# Fuzz corpus

Seeds for the fuzz targets in `fuzz/fuzz_targets`, one directory per target.
`scripts/fuzz` starts every campaign from them. Seeds are public and synthetic:
never add a captured input that may hold a secret.

| Directory | Written by | Checked by |
| --- | --- | --- |
| `storage_codecs`, `history_records`, `backup_stream` | `crates/agenc-relay-storage/examples/storage-seeds.rs` | `crates/agenc-relay-storage/tests/storage/fuzz_seeds.rs` |
| `conversation_*` | `crates/agenc-relay-conversations/examples/conversation-seeds.rs` | `crates/agenc-relay-conversations/tests/fuzz_seeds.rs` |
| `account_service_envelope`, `admin_command`, `crypto_wrappers`, `federation_*`, `invitation_text` | `crates/agenc-relay-testkit/examples/relay-seeds.rs` | `crates/agenc-relay-testkit/tests/fuzz_seeds/` |
| all others | by hand | `crates/agenc-relay-testkit/tests/fuzz_seeds/` |

Where a tool writes the seeds, run it again after a change of the format; its
first lines say how.

The comment at the top of a target says how it reads its input. Often the first
byte selects what the rest is. In `federation_object` it is the index of the
structure in `SCHEMA_REGISTRY`, so a structure added or removed before it moves
it.
`config_document/public` is a copy of
`crates/agenc-relay-config/tests/golden/public.toml`. The inputs of
`parse_render`, `tcp_framing` and `websocket` steer a sequence of operations and
have no format of their own.
