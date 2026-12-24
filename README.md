<p align="center">
  <img src="assets/arc-ansi.png" alt="ARC — AgenC Relay Chat, rendered as late-1990s ANSI terminal art">
</p>

<p align="center">
  <strong>AgenC Relay (<code>arcd</code>) is the server for AgenC Relay Chat (ARC).</strong><br>
  A federated chat relay in safe Rust.
</p>

## What it does

- Chat in the IRC tradition: nicknames, direct messages, public and secret channels, topics, modes, invitations,
  bans and kicks.
- Accounts whose password never reaches the server (OPAQUE), guests without an account, and an identity that is
  separate from nicknames and network addresses.
- TLS 1.3 only, and Tor onion services. No plaintext listener. Raw IP addresses are not logged.
- One standalone node, or a coordinator with edge nodes joined by an authenticated federation protocol.
- Every stored record is sealed and authenticated. Backups are signed, and restore, rekey and rollback detection are
  built in.
- Signed administration commands and an audit chain.
- Optional, off by default: WebSocket for browsers, and message history per channel.

The software is pre-release. Formats change without migration until 1.0.

| Repository | Contents |
| --- | --- |
| [agenc-relay-server](https://github.com/tetsuo-ai/agenc-relay-server) | The daemon and the protocol |
| [agenc-relay-sdk](https://github.com/tetsuo-ai/agenc-relay-sdk) | The client engine and the `arc` command line client |
| [agenc-relay-chat](https://github.com/tetsuo-ai/agenc-relay-chat) | Terminal and desktop applications |

## Build and run

```sh
cargo build --release
target/release/arcd --help
```

`rust-toolchain.toml` pins the compiler. The [operator guide](docs/operator-guide.md) covers installation, the first
configuration, certificates, backups and key rotation. [deploy/](deploy) holds the systemd and Tor templates.

## Find your way around

| Path | Contents |
| --- | --- |
| [docs/operator-guide.md](docs/operator-guide.md) | Running a node |
| [docs/websocket-and-history.md](docs/websocket-and-history.md) | The two optional services |
| [docs/arc-architecture-and-implementation-spec.md](docs/arc-architecture-and-implementation-spec.md) | Protocol and architecture in full |
| [protocol/](protocol) | Machine-readable registries; Rust constants are generated from them |
| `crates/agenc-relay-server` | The `arcd` binary |
| `crates/agenc-relay-runtime` | Connections, sessions, federation, state owner, storage bridge |
| `crates/agenc-relay-domain` | Chat rules as pure functions: no I/O, clocks or randomness |
| `crates/agenc-relay-storage` | Sealed records, transactions, recovery, backup, restore |
| `crates/agenc-relay-auth`, `-crypto` | Login, account operations, and every cryptographic adapter |
| `crates/agenc-relay-client-wire`, `-federation-wire`, `-types` | Wire formats and shared types |
| `crates/agenc-relay-config`, `-admin` | Configuration, and signed administration |
| `crates/agenc-relay-client-support`, `-transport` | Parts shared with clients |
| `crates/agenc-relay-testkit` | Models and fixtures for tests |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the [MIT license](LICENSE-MIT) at your
option. Contributions are accepted under the same terms.

The vendored crates under [vendor/](vendor) keep their upstream licenses; the changes listed in their
`AGENC-PATCH.md` files are offered under the terms above. The artwork under [assets/](assets) is not licensed under
these terms, and neither license grants rights to the AgenC or AgenC Relay names or logos.
