<p align="center">
  <img src="assets/arc-ansi.png" alt="ARC — AgenC Relay Chat, rendered as late-1990s ANSI terminal art">
</p>

<p align="center">
  <strong>AgenC Relay (<code>arcd</code>) is the server for AgenC Relay Chat (ARC).</strong><br>
  A federated chat relay in safe Rust.
</p>

## What it does

- Chat in the IRC tradition: nicknames, direct messages, public and secret channels, topics, modes,
  invitations, bans and kicks.
- Accounts whose password never reaches the server (OPAQUE), guests without an account, and an
  identity that is separate from nicknames and network addresses.
- TLS 1.3 only, and Tor onion services. No plaintext listener. Raw IP addresses are not logged.
- One relay for itself, or a network: a coordinator, and edges that are linked to it.
- End-to-end encrypted conversations between the devices of accounts, built on MLS. The relay orders
  and stores them and cannot read them. This protocol has had no independent security review.
- Post-quantum key exchange and signatures, for the most part together with classical ones. A
  [table](docs/architecture.md#23-which-cryptography-is-meant-to-withstand-a-quantum-computer) shows
  where, and what is still classical.
- Every stored record is sealed and authenticated. Backups are signed, and restore and rollback
  detection are built in.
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
cargo build --release --locked --package agenc-relay-server
target/release/arcd --help
```

`rust-toolchain.toml` pins the compiler. A C compiler is needed as well: on Debian and Ubuntu it is in the package
`build-essential`. The [operator guide](docs/operator-guide.md) begins with the installation and with
[a relay to try out](docs/operator-guide.md#a-relay-to-try-out); certificates, backups and key rotation follow.
[deploy/](deploy) holds the systemd and Tor templates.

## Find your way around

| Document | Contents |
| --- | --- |
| [Operator guide](docs/operator-guide.md) | Running a relay: installation, backups, keys, commands, the log |
| [Configuration](docs/configuration.md) | Every setting with its default and its bounds |
| [Architecture](docs/architecture.md) | How the relay is built, who has to trust whom, and the rules that always hold |
| [Client protocol](docs/client-protocol.md) | What clients and the relay send each other |
| [Encrypted conversations](docs/encrypted-conversations.md) | The protocol of the end-to-end encrypted chats |
| [Federation protocol](docs/federation-protocol.md) | The link between two relays of a network |
| [Administration protocol](docs/administration-protocol.md) | The signed commands of operators and the audit log |

| Path | Contents |
| --- | --- |
| [protocol/](protocol) | Machine-readable registries; Rust constants are generated from them |
| `crates/agenc-relay-server` | The `arcd` binary |
| `crates/agenc-relay-runtime` | Connections, sessions, federation, state owner, storage bridge |
| `crates/agenc-relay-conversations` | Formats, rules and checks of the encrypted conversations |
| `crates/agenc-relay-domain` | Chat rules as pure functions: no I/O, clocks or randomness |
| `crates/agenc-relay-storage` | Sealed records, transactions, recovery, backup, restore |
| `crates/agenc-relay-config`, `-admin` | Configuration, and signed administration |
| `crates/agenc-relay-auth`, `-crypto` | Login, account operations, and every cryptographic adapter |
| `crates/agenc-relay-client-wire`, `-federation-wire`, `-types` | Wire formats and shared types |
| `crates/agenc-relay-client-support`, `-transport` | Parts shared with clients |
| `crates/agenc-relay-testkit` | Models and fixtures for tests |
| `crates/agenc-relay-interop` | A second client of the encrypted conversations, with another MLS library, for tests |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT) at your option. Contributions are accepted under the same terms.

The vendored crates under [vendor/](vendor) keep their upstream licenses; the changes listed in
their `AGENC-PATCH.md` files are offered under the terms above. The artwork under [assets/](assets)
is not licensed under these terms, and neither license grants rights to the AgenC or AgenC Relay
names or logos.
