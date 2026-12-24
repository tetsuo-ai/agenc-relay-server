# Client transcripts

Each file is one connection. A line is `operation|encoding|payload`: `client`
sends bytes, `server` expects exactly these bytes, and `advance` moves the test
clock by that many milliseconds. `hex` payloads include the CRLF.

| File | Read by |
|---|---|
| `client-registration.transcript` | `crates/agenc-relay-testkit/tests/client_transcript.rs` |
| `daemon-ping-and-oper.transcript` | `crates/agenc-relay-server/tests/arcd/daemon/transcript.rs`, against a running `arcd` |
