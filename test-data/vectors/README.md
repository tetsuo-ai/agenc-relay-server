# Golden vectors

Tests read these files as fixed input. They never calculate the expected bytes
with the code under test. Binary fields are lowercase hexadecimal unless a
section below says otherwise. All keys, passwords and identities are synthetic.

| File | Contents | Read by |
|---|---|---|
| `base-federation-v1.vectors` | one minimal canonical encoding of every federation schema | `crates/agenc-relay-testkit/tests/federation_vectors.rs` |
| `client-wire-v1.vectors` | lines a client sends | `crates/agenc-relay-client-wire/tests/client_vectors.rs` |
| `server-wire-v1.vectors` | lines a server sends | `crates/agenc-relay-client-wire/tests/server_vectors.rs` |
| `websocket-upgrade.vectors` | WebSocket upgrade requests and refusals | `crates/agenc-relay-client-wire/tests/websocket_upgrade.rs` |
| `crypto.vectors` | HMAC, storage records, strict Ed25519, account HPKE | `crates/agenc-relay-crypto/tests/crypto_vectors.rs` |
| `opaque.vectors` | one complete OPAQUE registration and login | `crates/agenc-relay-auth/tests/opaque_vectors.rs` |
| `maintenance-audit-start.bin` | one signed maintenance audit event | `agenc-relay-admin` unit tests |

## Client and server lines

Each record is `surface|encoding|payload`. An `ascii` payload is one line
without its CRLF; a `hex` payload is a whole byte stream.

A server surface `accept/<name>` must decode and rebuild byte for byte from its
parts. `reject/<stage>/<error>/<name>` must fail at the framing, tags or
message stage with that error.

## Crypto and OPAQUE

Each record is `name|key=value|...`. The OPAQUE record holds the setup, the
fixed fake record, the registration messages and password file, the real and
fake login messages, the server states, the session key, the dummy-finish
input, the Argon2id parameters and every serialized length.

Two ignored tests write these files. They call the primitive crates directly,
never the production adapters. Their random generator is a SHA-512 counter
stream that only exists in the generators.

```sh
cargo nextest run -p agenc-relay-crypto --run-ignored only --no-capture
cargo nextest run -p agenc-relay-auth --run-ignored only --no-capture
```

They print the records; copy the output into the file after a review. Nothing
updates a vector automatically.
