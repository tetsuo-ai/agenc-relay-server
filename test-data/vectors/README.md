# Golden vectors

Tests read these files as fixed input. They never calculate the expected bytes
with the code under test. Binary fields are lowercase hexadecimal unless a
section below says otherwise. All keys, passwords and identities are synthetic.

| File | Contents | Read by |
|---|---|---|
| `base-federation-v1.vectors` | one minimal canonical encoding of every federation schema | `crates/agenc-relay-testkit/tests/federation_codec/` |
| `client-wire-v1.vectors` | lines a client sends | `crates/agenc-relay-client-wire/tests/client_vectors.rs` |
| `server-wire-v1.vectors` | lines a server sends | `crates/agenc-relay-client-wire/tests/server_vectors.rs` |
| `websocket-upgrade.vectors` | WebSocket upgrade requests and refusals | `crates/agenc-relay-client-wire/tests/websocket_upgrade.rs` |
| `crypto.vectors` | HMAC, storage records, sealing with X-Wing | `crates/agenc-relay-crypto/tests/crypto_vectors.rs` |
| `rfc10073-mldsa65-ed25519-sha512.vectors` | the example of RFC 10073 for the hybrid signature | `crates/agenc-relay-crypto/src/signature.rs` |
| `mls-suite-0x0020.vectors` | published examples for the parts of the MLS cipher suite 0x0020 | `crates/agenc-relay-interop/tests/provider.rs` |
| `opaque.vectors` | one complete OPAQUE registration and login | `crates/agenc-relay-auth/src/opaque/tests.rs` |

## Client and server lines

Each record is `surface|encoding|payload`. An `ascii` payload is one line
without its CRLF; a `hex` payload is a whole byte stream.

A server surface `accept/<name>` must decode and rebuild byte for byte from its
parts. `reject/<stage>/<error>/<name>` must fail at the framing, tags or
message stage with that error.

## Crypto

Each record of `crypto.vectors` is `name|key=value|...`. An ignored test writes
the file. It calls the primitive crates directly, never the production adapters:

```sh
cargo nextest run -p agenc-relay-crypto --run-ignored only --no-capture
```

It prints the records; copy the output into the file after a review. Nothing
updates a vector automatically.

## OPAQUE

`opaque.vectors` holds one exchange made from fixed random numbers, one
`name=value` in each line. The test makes the exchange again and compares every
message.
