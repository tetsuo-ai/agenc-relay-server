# Architecture

This document explains how the relay is built, for people who change or review its code. Sections 1
to 3 say what the relay is, who has to trust whom, and which identities and keys there are.
Sections 4 to 9 show how it works inside. Sections 10 to 14 are about its operation, the rules that
always hold, and the tests.

The bytes on the wire, the settings and the work of an operator are described elsewhere:

| Document | Subject |
| --- | --- |
| [Client protocol](client-protocol.md) | connections, lines, logins, commands, history |
| [Encrypted conversations](encrypted-conversations.md) | the end-to-end encrypted chats |
| [Federation protocol](federation-protocol.md) | the link between two relays of a network |
| [Administration protocol](administration-protocol.md) | signed commands, the audit log |
| [Configuration](configuration.md) | every setting with its default and its bounds |
| [Operator guide](operator-guide.md) | install, run, back up and repair a relay |

The code is in `crates/`. The name of every crate begins with `agenc-relay-`, which this document
leaves out: `storage` is the crate `agenc-relay-storage`, and `storage/src/engine.rs` is the file
`crates/agenc-relay-storage/src/engine.rs`.

## 1. What the relay is

AgenC Relay is a chat server for Linux. One program, `arcd`, is the whole server. Clients connect
to it directly, with a WebSocket or through a Tor onion service, always with TLS. They exchange
lines of text with it in the manner of IRC. A client that has given a nickname and was let in has a
*session*, which lasts as long as its connection. People talk in two ways:

- **Plain chat** consists of channels and of direct messages between nicknames. The relay reads
  every message, checks whether the sender may send it, and passes it on. It keeps a history only
  for channels that want one.
- **Encrypted conversations** are direct conversations and channels between the devices of
  accounts. The clients encrypt with MLS (RFC 9420). The relay puts the messages in order and keeps
  them for devices that are away. It cannot read them.

A network has one or several relays, called nodes. The setting `network.role` says what a node is:

- The **coordinator** keeps the accounts, the channels, the history and the encrypted conversations
  of the network. There is exactly one. It can have clients of its own, and it is a complete
  network without any edge.
- An **edge** accepts clients and hands to the coordinator what they want. It keeps a copy of what
  its clients may know (section 9). A coordinator can have up to 64 edges.

The relay does not offer:

- **Anonymity.** It stores no addresses and shows none to other people. But whoever watches the
  network at both ends can match times and sizes.
- **A second coordinator.** While the coordinator is away, nobody new gets in at an edge, and the
  clients of an edge cannot send messages.
- **Links to IRC servers.** A network consists of relays of this kind only.
- **Protection of the devices.** Whoever controls a device reads what its owner reads.

## 2. Who has to trust whom

### 2.1 What each side sees and can do

**The operator of the coordinator**, or somebody who has broken into it, reads all plain chat,
knows nicknames, members and times, and can change, drop or invent messages. Of the encrypted
conversations this person sees who takes part, the names, topics and settings of channels, and the
time and size of every message, but cannot read or forge a message or add a device to an account.
Section 1.1 of [Encrypted
conversations](encrypted-conversations.md#11-what-the-server-can-and-cannot-do) has the complete
list. The login name of an account is visible to the coordinator while somebody logs in with the
password, but the password itself never reaches it.

**The operator of an edge** reads the plain chat of the clients that are connected to this edge,
and sees their addresses. This person can act for a session as long as it is open at this edge. The
coordinator refuses commands for the sessions of other nodes, and sessions of accounts that nobody
has logged in to. Login names and passwords stay hidden from an edge, because clients seal them for
the coordinator. An edge gets only what its clients may know.

**Whoever watches the network** between a client and its node sees addresses, times and sizes. What
is sent is inside TLS 1.3.

**Other people** never see an address. They see somebody's nickname and display name, the label
that an account may give itself, and a random user and host name, the *cloak*, which is new for
every session. Everybody can list the members of a public channel, and can find out whether a
nickname is in use, for example by writing to it. Apart from that the relay says that somebody is
online only to people who share a channel with this person, to accounts if both have each other as
contacts, or to everybody if the account allows it. A hidden channel (mode `p` or `s`) is answered
like a channel that does not exist. Only who tries to make a channel with the same name can conclude
that there is one. In encrypted conversations people also see somebody's devices with their names,
if the account accepts them or takes part in a conversation that lets them in.

**A thief of the disk** finds sealed rows. Without the key files the thief sees random identifiers
and the number and size of the rows; names and logins appear only as hashes made with a secret key.
With the key files the thief reads everything that the relay has stored. `arcd init` puts the keys
and the database into the same data directory. Backups are sealed like the database and do not
contain the keys.

### 2.2 What is not protected

- **Who talks to whom, and when.** The coordinator has to know it for both kinds of chat.
- **Staying in a conversation.** The other members believe the relay when it says that a device was
  unlinked or that an account has left. The word of the relay is therefore enough to have a device
  or an account removed.
- **The age of a device list.** The relay can hold back a newer list of an account's devices (its
  *roster*, section 3.2). An unlinked device then goes on looking valid to other people.
- **The first contact.** A client takes the root key of an account that it meets for the first time
  from the relay. Only when two people compare their safety numbers do they know that it is right.
- **Some things against a quantum computer.** A password is proved with OPAQUE, which is classical
  cryptography, but its messages travel inside hybrid encryption (section 2.3). Certificates of
  public authorities and Tor are classical as well.
- **Some old copies.** The relay notices an older database, but not if the file `rollback.guard` of
  the same moment has been put back too, and after a crash perhaps not if the copy lacks only the
  last 64 commits (section 6.5).

There has been no independent security review of the protocol for encrypted conversations.

### 2.3 Which cryptography is meant to withstand a quantum computer

*Hybrid* means that a post-quantum and a classical algorithm work together, and an attacker has to
break both.

| Use | Algorithms | Kind |
| --- | --- | --- |
| Key exchange of all TLS connections | ML-KEM-768 with X25519 | hybrid |
| TLS keys that `arcd init` makes | ML-DSA-65 | post-quantum |
| TLS certificates of public authorities | what the authority uses | classical |
| Signatures of relays, operators, accounts, devices | ML-DSA-65 with Ed25519 | hybrid |
| Signatures of backups and of the audit log | ML-DSA-65 with Ed25519 | hybrid |
| Sealed account messages | HPKE with X-Wing: ML-KEM-768 with X25519 | hybrid |
| Encrypted conversations: encryption | MLS with ML-KEM-768 and X25519 | hybrid |
| Encrypted conversations: signatures in the group | ML-DSA-44 | post-quantum |
| Proof of a password | OPAQUE with ristretto255 | classical |
| Rows of the database, backups | XChaCha20-Poly1305 with 256-bit keys | symmetric |

TLS offers no other key exchange, so a client without `X25519MLKEM768` cannot connect
(`transport/src/tls.rs`). The signatures with two algorithms are the composite signatures of RFC
10073, each bound to one of ten purposes (`crypto/src/signature.rs`). The other parts are in
`crypto/src/sealing.rs`, `crypto/src/storage.rs`, `conversations/src/rules.rs` (MLS suite `0x0020`)
and `auth/src/opaque/suite.rs`.

## 3. Identities and keys

### 3.1 Identifiers

Rights belong to an identifier, never to a name. A name can pass to somebody else, an identifier
cannot. All of them are random, except that of a device (`types/src/identifiers.rs`, for
conversations `conversations/src/identity.rs`).

| Identifier | Bytes | What it names |
| --- | ---: | --- |
| network | 32 | the network. Signatures and stored rows are bound to it |
| server | 16 | a node |
| server incarnation, database instance | 16 each | the database of a node; new after a restore |
| recovery epoch | 16 | the unbroken history of a node's data; new after a restore |
| account | 16 | an account, written `a_…` |
| device | 16 | a device: the beginning of the fingerprint of its leaf key |
| user, session | 16 each | one session of a client |
| channel instance | 16 | one creation of a channel. A later channel of the same name is another |
| message | 16 | a message of plain chat |
| conversation | 32 | an encrypted conversation |

### 3.2 Keys of accounts and devices

An account has a **root key**. The devices of the account hold its private half; the relay knows
only the public one. The root key signs two things: a credential for each device, and the
**roster**, which is the complete and numbered list of the account's devices (at most 16). A device
has two keys of its own. With the **leaf key** it signs inside the encrypted groups. With the
**login key** it logs in: it signs a challenge of the relay together with a value that belongs to
this TLS connection only.

A **password** is for people without a device. It opens sessions for plain chat. With it a person
can also set a new password, replace the root key and delete the account. It cannot add a device to
the roster, because that needs the root key itself. An account with a replaced root key is a new
identity for everybody else. Sections 3 to 5 of [Encrypted
conversations](encrypted-conversations.md#3-identity) describe these keys and how a new device gets
the root key.

### 3.3 Key files of a relay

`arcd init` writes these files into `keys/`, the last four only for a coordinator, and a TLS key
for clients only if the relay has such a listener. Each holds random bytes and nothing else.

| File | What it is for |
| --- | --- |
| `storage-master.key` | seals every row of the database and of the backups |
| `rollback-guard.key` | authenticates the counters of the database and `rollback.guard` |
| `login-index-g1.key` | makes the hash under which a login name is stored |
| `backup-signing.key` | signs backups |
| `audit-signing.key` | signs the audit log |
| `federation-signing.key` | signs the first message to another relay |
| `federation-tls.key` | TLS key on the links to other relays |
| `client-tls.key`, `onion-tls.key` | TLS keys of the listeners for clients |
| `account-service.key` | opens the account messages that clients seal, also recorded ones |
| `invitation.key` | makes and checks invitations |
| `opaque-server-setup.key` | the relay's half of all passwords. Without it none is valid |
| `opaque-fake-credential.key` | makes up an answer for login names that do not exist |

The configuration can name more: a TLS key for operators who connect from elsewhere, a key that
belongs to a certificate of a public authority, the previous key of the login index while it is
being changed, and an access token that clients have to send with `PASS`.

The relay reads these files when it starts, and refuses one that others could read or replace, or
that has the content of another (`config/src/secrets.rs`; [Secrets](configuration.md#secrets) has
the exact rules). In memory the keys are in types that erase themselves and cannot be printed. Two
files in `trust/` say which keys count for the signatures of old backups and of old parts of the
audit log. [Replace keys](operator-guide.md#replace-keys) in the operator guide tells how to change
each key.

## 4. Crates, threads and tasks

### 4.1 The crates

Apart from its tests, a crate uses only crates that stand above it in this table.

| Crate | What it does | Uses |
| --- | --- | --- |
| `types` | identifiers, names, masks, numbers of the protocols | none |
| `transport` | TLS of all connections, the relay's certificates; the way through Tor | `types` |
| `crypto` | signatures, sealing, stored rows; for a relay also the pool of worker threads | `types` |
| `domain` | the rules of plain chat: state, rights, changes, who may see what | `types` |
| `client-wire` | lines of clients, their grammar, the steps of registration | `types` |
| `federation-wire` | lines and objects on the link of two relays | `types` |
| `client-support` | what a client needs to find a relay | `crypto`, `types` |
| `auth` | passwords (OPAQUE), account messages, invitations | `crypto`, `types` |
| `admin` | signed commands of operators, events of the audit log | `crypto`, `types` |
| `conversations` | objects, checks and limits of the encrypted conversations | `crypto`, `types` |
| `config` | the configuration file, key files | `client-support`, `crypto`, `types` |
| `storage` | the database, its ledger, backups and restores | `crypto`, `domain`, `types` |
| `runtime` | the running relay: sockets, tasks, state owner, services | all above |
| `server` | the program `arcd` and its commands | `runtime` and most others |
| `testkit` | clocks, clients, models for tests | `conversations`, `crypto`, `domain`, `types` |
| `interop` | test client with another MLS library | `conversations`, `crypto`, `testkit`, `types` |

The commands that need no running relay, such as `arcd init`, do their work in
`runtime/src/offline.rs` and the files below `runtime/src/offline/`. `server` reads their options
and prints the result.

Some rules shape all crates:

- `domain` has no sockets, files, clocks or random numbers. Its caller hands in the time and the
  random values, so all rules of plain chat can be tested without a server. The wire crates have no
  sockets either.
- Names and numbers of the protocols stand in `protocol/`. `scripts/generate-registry.py` makes
  Rust code from them, and `scripts/check generated` compares the two.
- Unsafe code is forbidden. The lints also refuse `unwrap`, `expect`, `panic!`, unchecked indexing
  and message queues without a bound (`Cargo.toml`, `clippy.toml`), and `scripts/check lint`
  refuses `testkit` and `interop` in the dependencies of `arcd`.
- What a client shares with the relay also builds for a browser (`wasm32-unknown-unknown`), where
  there is no C library and no thread: `types`, `crypto`, `transport`, `client-wire`,
  `client-support`, `auth` and `conversations`. There `crypto` is without its feature `server`,
  which holds the pool of worker threads and the hash of the WebSocket handshake. And `transport`
  takes the cryptography of TLS from libraries in pure Rust instead of AWS-LC, with the same
  suites and the same key exchange. Such a client is never a server, and it knows a relay by its
  key alone, so the only signature that it checks is ML-DSA-65. Tests let the two kinds of
  cryptography meet (`transport/src/tls.rs`), and `scripts/check browser` builds these crates so.

### 4.2 Threads

| Thread | How many | Work |
| --- | --- | --- |
| `arcd-tokio` | `server.tokio_worker_threads` | sockets and tasks, the state owner among them |
| `agenc-crypto-N` | `server.crypto_worker_threads` | slow cryptography |
| `arcd-storage-owner` | 1 | everything that is done with the database file |
| `arcd-storage-bridge` | 1 | waits for answers of the storage, hands them to the state owner |
| `arcd-log` | 1 | writes the log files |

Tokio also has threads for blocking work. The relay uses them to wait for the storage, to read files
for a reload or a backup, and to check the audit log. A tokio worker never blocks: whatever takes
long goes to one of the other threads, and the answer comes back as a message.

The crypto threads take three kinds of jobs: keys of channels, account messages, and checks of
encrypted conversations. Each kind has a limit of its own, and the checks never take all threads,
unless there is only one. A job that finds no place waits, and the jobs start in the order in which
they came, except that a kind at its limit lets the others pass. Only the keys of channels have an
end to that: when 64 of them wait, the client hears that it has to try again later
(`crypto/src/worker.rs`, `runtime/src/bridge/crypto.rs`). Reads of the storage wait in the same way
(`runtime/src/bridge/storage.rs`).

### 4.3 Tasks

`runtime/src/daemon/owners.rs` starts the tasks that live as long as the relay:

| Task | What it does | Code |
| --- | --- | --- |
| state owner | owns everything that the relay knows about chat | `runtime/src/state_core/mod.rs` |
| listeners | own their sockets and the tasks of their connections | `runtime/src/listener/mod.rs` |
| links | owns the TLS streams to other relays | `runtime/src/federation/owner.rs` |
| administration | commands of operators, the audit log | `runtime/src/admin/owner.rs` |
| maintenance | wakes the state owner every minute and hour | `runtime/src/daemon/maintenance.rs` |
| signals | hands on SIGTERM, SIGINT and SIGHUP | `runtime/src/supervisor/signal.rs` |

A listener starts a task for each connection, which has a reading and a writing half
(`runtime/src/connection/mod.rs`). A WebSocket is unpacked below them (`runtime/src/wss/stream.rs`),
so they see the same lines as with every other client. For each job of a crypto thread a small task
waits for the result. Every task has an owner that waits for its end. If a connection or a link
fails, only this one is lost. If one of the tasks in the table fails, the relay stops (section 12).
All queues between tasks have a bound.

## 5. The state owner

### 5.1 One owner

One task owns all that the relay knows about chat and can change: sessions, nicknames, accounts,
channels, the records of the encrypted conversations, the buckets that limit commands, and the
timers. This is `StateCore`. Everybody else sends it a message and gets one back. So there are no
locks around the state, no two changes at the same time, and one order of events for everybody.

`StateCore` has two parts. The *context* (`StateCoreContext`) holds the state and knows how to
change and store it. The *router* (`RegistrationRouter` in `runtime/src/registration.rs`) knows the
clients: it decides what a line means and asks the context to carry it out. The account service
(section 7.2), the service for encrypted conversations (section 8) and the node's part in the
federation (section 9) live inside the router.

### 5.2 From a line to the answer

```mermaid
sequenceDiagram
    participant C as Connection task
    participant S as State owner
    participant D as Storage owner
    C->>S: parsed line
    S->>S: charge, plan, reserve room
    S->>D: batch of rows
    D-->>S: receipt, after the commit
    S->>S: apply the plan in memory
    S->>C: answer, and lines for others
```

1. The reading half of the connection cuts the stream into lines and parses them. By default it
   reads on only while fewer than 32 lines of the client are not answered yet. So a client that
   sends more slows only itself down. The end of the stream takes its turn behind the last line, so
   everything before it is answered (`runtime/src/connection/reader.rs`).
2. The state owner takes the lines of all clients in turn, one from each
   (`runtime/src/state_core/client_input.rs`).
3. The router looks where the client stands: not registered yet, in a login, or with a session. A
   command of a session becomes a `CanonicalCommand`. From here on nothing depends on how the line
   was written, and a command from an edge takes the same way.
4. The command is charged to its buckets (section 10.2). The domain crate checks the rights and
   answers with a *plan* (`MutationPlan`): what changes, and who learns about it. A plan changes
   nothing yet. It is valid only for the revision of the state for which it was made; every change
   makes a new revision (`domain/src/decision.rs`).
5. The lines for all recipients are measured, and memory and room in their queues are reserved
   (`runtime/src/state_core/fanout.rs`). A recipient without room is closed (section 10.3), and the
   others get their lines.
6. If the plan changes stored rows, they go to the storage as one *batch* (`StorageMutationBatch`),
   and the state owner waits. Joining a channel is such a plan. A plan without rows is carried out
   at once, for example a message that is not kept and that no edge has to hear of.
7. When the *receipt* (`CommitReceipt`) has come, the plan is applied in memory. Then the lines go
   into the queues, and the writing halves send them.

Some commands need slow work first, for example Argon2id for the key of a channel. Such a command
waits for up to 30 seconds without holding up other clients, and its rights are checked again
afterwards (`runtime/src/channels/deferred_authority.rs`). A client gets its answers in the order
of its lines. While one line is being worked on, or the registration is being stored, the further
lines of this client wait (`runtime/src/registration/held_lines.rs`).

### 5.3 Why nobody hears of a change before it is stored

Suppose the relay told a client that its password has changed, and crashed before the change was on
the disk. After the restart the client would rely on something that the relay does not know.
Therefore the answer, the lines for other people and the events for edges all leave after the
receipt of the storage. The state in memory changes only then too, so no other command can build on
something that might not be stored.

### 5.4 What waits, and who comes next

The state owner has at most one batch at the storage. From the moment when a change is planned
until the storage has answered, it takes no new input: no lines, no requests, no messages of links
or operators. The same holds for the few milliseconds in which the storage installs a checkpoint
(section 6.5). The state owner still takes the end of connections, due timers, the answers of the
storage, a new configuration and the order to stop.

When it is free again, finished reads of the storage, finished jobs of the crypto threads, commands
of operators and due timers come first, in this order. After them the messages of links take turns
with everything else: after one of them comes something else, if anything else waits. A coordinator
also has long work of its own to do for its links, for example to end the thousands of connections
of an edge that does not come back. It stores one batch of this work between two requests of edges
(`runtime/src/federation/coordinator/mod.rs`). Among the rest two sides take turns as well
(`runtime/src/state_core/requests.rs`):

- lines of clients, up to 64 in a row or until one of them has started a batch;
- the waiting requests for encrypted conversations and a step of the relay's own work for them,
  until one of them has started a batch.

So nobody waits for more than a few batches of the others. A batch holds one change, normally that
of one command. Two things are gathered. Up to 1,024 messages of encrypted conversations share a
batch (section 8.2). And because thousands of connections can break at the same moment, all sessions
that have ended while a batch was at the storage end together with the next one, up to 128 at a time
(`runtime/src/registration/ended.rs`). If the storage refuses so many, half as many come next.

### 5.5 When the storage refuses, or does not know

The storage gives one of three answers:

- **Committed.** The plan is applied.
- **Rejected.** Nothing has changed on the disk, for example because it is full. The plan is
  dropped, the client is told that its command has failed, and the relay goes on. After a change
  that no client waits for, such as the end of a session or the deletion of old rows, the relay
  tries again, but only a second later. Otherwise the clients would never have their turn.
- **Indeterminate.** An error came at a moment when nobody can say whether the change is on the
  disk. The state owner ends, and with it the relay. The client gets no answer, because each answer
  could be wrong. The next start reads what is stored. The same happens if the disk has failed
  before the change was written, because the database then takes nothing more until a start opens it
  again.

The relay also stops if rows were stored and their plan cannot be applied in memory. It never goes
on with a state that may differ from the disk.

### 5.6 Time

All timers of the state owner are entries in one heap (`runtime/src/state_core/timers.rs`): the end
of a registration, the next ping, a waiting command, the next sweep. No timer has a task of its own.

Times that matter outside, like the end of a suspension, need the clock of the computer. Once a
minute the relay compares it with the monotonic clock, which only counts seconds and cannot be set.
If the two differ by more than five minutes, or by more than a second for five minutes, the relay
does not trust the clock until both have agreed for ten minutes. If the clock was set back, these
minutes begin when it has reached the old time again. Until then the relay deletes no messages, key
packages, rows of accounts or events of the audit log because of their age, except the expired key
packages of a device that sends new ones. The files of the log always go by the clock alone. The
relay also refuses new accounts for people with an invitation. Channels go on: a message has the
time of the clock, but in a channel with a history never an earlier one than the message before it.

## 6. Storage

### 6.1 Engine and files

The engine is [redb](https://docs.rs/redb), a key-value store in Rust. It never overwrites a page
that is in use. A transaction goes into free pages, and one flush of the disk publishes it: the
pages, and the header that names them and those of the state before. If the power fails meanwhile,
any part of this can be missing. The next opening finds that out by the checksums and takes the
state before. So a transaction is on the disk completely or not at all. The checksums are not
cryptographic, but no client can make a wrong one fit: every row is sealed with a random nonce
(section 6.3), so a client neither knows nor chooses the bytes of a page. The copy in `vendor/` has
two additions (`vendor/redb-4.2.0/AGENC-PATCH.md`):

- A transaction can have an allowance, to which every growth of the file is charged before it
  happens. The relay begins a transaction only if the disk has room for the whole allowance (section
  6.9), so a full disk cannot stop it halfway.
- Every page that is read from the file has to fit its checksum, so a damaged file gives an error,
  and never a crash or a wrong row. Only in the bulk tables (section 6.2) a page that does not fit
  is still used if its rows can be told apart, because there each row shows by itself whether it is
  damaged.

The state directory (`storage.state_dir`, on ext4 or XFS) has three files:

| File | Content |
| --- | --- |
| `database.redb` | all tables |
| `rollback.guard` | a commit that the database has reached (section 6.5) |
| `writer.lock` | is locked as long as a process works with the directory |

One thread has the database open and does everything with it, one request after the other
(`storage/src/owner.rs`). A backup and a checkpoint take long, so it does them in slices and serves
batches and reads between two of them.

### 6.2 Tables

There are three kinds of tables (`storage/src/schema.rs`):

- **tracked**: the start reads and checks every row, the ledger (section 6.5) knows every change,
  and a backup contains the table;
- **bulk**: large data of the encrypted conversations that changes with every message. The rows are
  sealed too, and stored in the same transactions as the others, but the checks of the start, the
  ledger and the backup pass over them. Whoever reads such a row notices damage, but nobody notices
  if somebody has put back an older version of it. After a restore the table is empty;
- **control**: what the storage needs for itself.

| No. | Table | Kind | One row is |
| ---: | --- | --- | --- |
| 0 | `key_check` | control | a known value that shows whether the storage key is the right one |
| 1 | `account` | tracked | an account: root key, policies, contacts, reserved nicknames |
| 2 | `login_index` | tracked | the keyed hash of a login name: its account, or when it is free |
| 3 | `opaque_record` | tracked | what the relay needs to check the password of an account |
| 4 | `nickname_reservation` | tracked | the keyed hash of a reserved nickname with its account |
| 5 | `spent_invite` | tracked | a used invitation, until seven days after its end |
| 6 | `session` | tracked | a session of a client |
| 7 | `channel` | tracked | a channel: modes, topic, members, roles, bans, invitations |
| 8 | `channel_name` | tracked | the keyed hash of a channel name with its channel |
| 9 | `federation_peer` | tracked | another relay and how far the exchange with it has come |
| 10 | `federation_origin` | tracked | a client connection of an edge |
| 11 | `request_result` | tracked | a request of an edge with its result, to carry it out once |
| 12 | `state_meta` | control | the commit number and the byte sums of the database |
| 13 | `integrity_manifest` | control | which tracked rows one batch has changed |
| 14 | `integrity_checkpoint` | control | number and digest of all tracked rows at one moment |
| 15 | `edge_outbox` | tracked | an event that an edge has not confirmed yet |
| 16 | `edge_projection` | tracked | something that the clients of an edge may know |
| 17 | `history` | tracked | a kept message of a channel, or the state of a channel's history |
| 18 | `audit` | tracked | a signed event of the audit log |
| 19 | `audit_checkpoint` | tracked | a signed summary in the place of old events |
| 20 | `login_index_key_state` | tracked | which keys the login index uses |
| 21 | `storage_construction` | tracked | the mark of an unfinished restore |
| 22 | `storage_operation` | tracked | a finished restore: from what the database was made |
| 23 | `roster` | tracked | the signed list of an account's devices |
| 24 | `conversation` | tracked | an encrypted conversation: settings and participants |
| 25 | `key_package` | tracked | the key package of a device that may be used more than once |
| 26 | `conversation_state` | bulk | the state of a log, its members, or a device's key packages |
| 27 | `conversation_data` | bulk | an entry of a log, a group or a Welcome |
| 28 | `one_time_key_package` | bulk | a key package that is used once |

Section 8 explains the words in the last rows. The text of a plain message reaches the disk only
where it has to: in `history`, if the channel wants it, and in the tables for an edge, until the
other side has it.

### 6.3 Rows

Every row is sealed with XChaCha20-Poly1305 (`storage/src/sealed.rs`). Each table has a key of its
own, derived from the master key and the identity of the database. The table, the format of the
content and the key of the row are bound into it. So a row cannot be moved to another place or into
another database without being noticed. The keys of the rows are not encrypted; where they would
show a name, they are a keyed hash of it.

`storage` knows what is in the rows of plain chat (`storage/src/domain_records.rs`,
`storage/src/history_records/mod.rs`), of the federation (`storage/src/federation_records.rs`), of
the login index (`storage/src/login_index.rs`) and of a restore (`storage/src/construction.rs`).
The other rows are made elsewhere: those of the tables 3 and 5 in `runtime/src/accounts/rows.rs`,
those of the audit log in the crate `admin`, and rosters in `runtime/src/rosters.rs`. The tables 24
to 28 have their keys in `runtime/src/conversations/rows.rs` and their content in
`conversations/src/stored.rs`.

### 6.4 A commit

A batch names the rows to store and to delete, the version of every tracked row that it replaces,
and the state of the database on which it builds. The state owner keeps the versions of all tracked
rows in memory for this (`runtime/src/state_core/durable.rs`). The storage then does the following
(`commit_inner` in `storage/src/engine/commit.rs`):

1. It compares the state with that of the database, and refuses the batch if they differ.
2. It checks that the disk has room (section 6.9), and then the versions of the rows.
3. It takes a random nonce for each row. Nonces are counted: a block of 65,536 is reserved in a
   commit of its own before the first is used. At most 2^40 rows are sealed in one database.
4. It seals the rows and writes the manifest of the change (section 6.5).
5. It stores the rows, the manifest and its own counters in one transaction.
6. With every 64th commit it replaces `rollback.guard` (section 6.5).
7. After every 16th batch it collects the pages that have become free, so that they are used again.
   If there are too many for one transaction, the next batches go on with it.

One batch comes after the other, so the flushes of the disk decide how many there can be in a
second. The transaction needs one flush. A new guard needs two and a collection one, which makes
another six for 64 batches. A new block of nonces and a longer file need one each, but both are
rare.

An error before the transaction is committed makes the batch *rejected*, a later one or a failure of
the disk *indeterminate* (section 5.5). A batch has at most one plan, 65,535 tracked rows, 4,096
bulk rows and 16 MiB. A batch that ends one session or changes an account may be larger
(`is_indivisible` in `storage/src/mutation.rs`). It writes every channel that the sessions are in,
and other people decide how large these are. If it were refused, the sessions could never end. But
it has to fit into one commit (section 6.9), which has room for 40 MB of channels. With the default
limits the channels of a session have less than half of that. The sessions of an account can have
more together. Then an operator has to end some of them before the account can change.

All data together may have `storage.database_max_bytes`, and a backup of it
`storage.backup_max_bytes`. If a batch would exceed one of the two, the storage refuses it, but only
if it makes the rows larger (`require_room` in `storage/src/mutation.rs`). So sessions can end,
accounts can be deleted and old rows go even when there is too much, for example because the relay
was started with a lower limit. Some rows are left out of this comparison, because nothing can end
without them: the manifests, the audit log and the tables `federation_peer`, `federation_origin`,
`request_result`, `edge_outbox` and `edge_projection`. The relay deletes these by itself. A start, a
checkpoint and a restore do not ask how much there is.

### 6.5 Ledger, checkpoints and guard

Three things show whether the tracked rows are complete and the newest ones.

**Manifests.** Each batch with tracked rows writes a manifest. It names every changed row with its
version before and after, and contains the hash of the manifest before. All manifests together are
the ledger, a chain without a gap.

**Checkpoints.** The chain would grow for ever, and a start would have to follow all of it.
Therefore the storage makes a checkpoint from time to time (`storage/src/engine/checkpoint_job.rs`):
the number of all tracked rows and a digest of them, as they were after one certain batch, the
*cut*. It begins by itself when `storage.integrity_checkpoint_manifests` manifests, by default
100,000, have gathered since the last cut, at the latest with 750,000 of them, or when they have
3 GiB or a 64th of `storage.database_max_bytes`. First it opens every tracked row in a snapshot
of the cut, 1,024 rows or 1 MiB at a time, and serves up to 32 requests between two of these slices.
So batches, reads and reloads go on. Only a backup waits until all rows are read, and a checkpoint
does not begin during a backup.

Then the state owner asks for the installation, before its next batch or within five seconds, and
takes no input until the answer. The installation is one small commit. From then on the limits, the
start and the backup pass over the manifests up to the cut, and each batch deletes up to 256 of them
or 1 MiB. The last two checkpoints are kept. With 1,000,000 rows of 500 bytes on an NVMe disk a
slice takes about 3 ms, all of them 3 s, or up to 14 s beside many batches, and the installation 3
to 5 ms. So a batch waits a few milliseconds for a checkpoint.

If the storage refuses a checkpoint, the log says `integrity_checkpoint_refused`, and it tries again
after 10,000 more manifests or 256 MiB of them. With 1,000,000 manifests or 4 GiB since the last cut
it refuses every batch with tracked rows, and each refusal begins a new attempt. A stop does not
wait for a checkpoint and makes none.

One thing escapes: somebody can change the file of a running relay in such a way that a row is back
at an older version of the same length. A checkpoint that is made before the next start covers it.

**The guard.** An older copy of the whole database would still have a perfect chain. Therefore
every commit writes a control record into the database. It says how many commits there were and how
many nonces are reserved, and both numbers only grow. The file `rollback.guard` names one of these
records, with its numbers and its hash. Both are authenticated with keys that are derived from
`rollback-guard.key`.

The guard is written anew with every 64th commit and at an ordinary stop
(`storage/src/engine/steps.rs`). The commit that it names is always on the disk before. The new
guard is a file that is written and flushed, then takes the place of the old one, and then the
directory is flushed. So there is always a complete guard. The relay refuses to start
(`storage/src/recovery.rs`)

- if one of the two numbers of the database is smaller than in the guard,
- if both are the same, but the control record is another one,
- if the guard belongs to another database, is damaged or is missing.

A database that is further than its guard is accepted, and the start writes a new guard. That is so
after every crash. It has a price: after a crash the start also accepts an older copy of the
database that has come as far as the guard. It can lack up to 64 commits, and nothing shows that.
After an ordinary stop every older copy is noticed. If somebody puts back an old database together
with the guard of the same moment, nothing shows it in either case.

### 6.6 The start

A relay does not trust its disk. Before it opens a listener, it reads everything that it relies on
(`startup_scan` in `storage/src/engine/scan.rs`, then `runtime/src/daemon/recovery.rs`):

1. The keys that sign backups and the audit log have to be valid today according to the files in
   `trust/`.
2. The directory is locked, what an interrupted run left behind is removed, and database and guard
   are compared (section 6.5).
3. The chain of manifests is checked. The rows are followed back along it to the last checkpoint,
   where their number and digest have to agree.
4. Every tracked row is opened. Its content, its references to other rows and the byte sums have to
   be right.
5. The state in memory is built from the rows. An account without a password record, or with
   devices but without a roster, is refused.
6. The audit log is read and checked from its oldest event to its newest.

If one of these steps fails, the relay does not start, and the error says in which part the fault
is. Nothing is skipped and nothing is repaired by guessing. A damaged tracked row therefore stops
the next start, and so does a damaged page of the tables that the engine keeps for itself, because
without them nothing could be stored. The way back is a backup. A damaged bulk row costs only what
is in it (section 8.3).

After a crash the engine checks every page of the file, and one that is damaged stops the start.
There is one exception: if the last commit has written the page, the engine takes it for a commit
that the crash has interrupted, and goes back to the state before. If the guard names that commit,
the state before is an older one, and the relay does not start.

Before this check the relay lets the system forget what it has of the file in its memory
(`open_with_faults` in `storage/src/redb_store.rs`), so that the engine reads what is on the disk. A
disk can refuse a flush. Then the relay stops, but the system goes on to show every reader the pages
that have not got to the disk, and never writes them again. A start that built on them would lose
the whole database with the next power failure. This start finds the last commit incomplete and goes
back to the state before.

The first work of the state owner is to end the sessions that were open at the end of the last run.
The lines of clients wait until that is done, so everybody can come back under the same nickname. A
coordinator leaves out the sessions of its edges, because these clients may still be connected
(section 9).

If the disk has less space free than its reserve, steps 3 and 4 have no room for their scratch
files, and no session can be closed. The relay starts all the same, refuses every change, and makes
up for all this when there is space again. The service does not start it: `arcd check-config` runs
first and refuses.

### 6.7 Backup and restore

A backup is one file: a header, the rows of all tables except the bulk ones, and a trailer with a
hash and a signature (`storage/src/backup.rs`). The rows stay sealed as they are in the database.
All of it comes from one moment, while the relay goes on storing. The storage checks every row
before it copies it, and reads the finished file again. Only then does the file get its name.

A restore, `arcd storage restore`, is for a relay that does not run (`storage/src/restore.rs`). It
checks the backup, builds a new database in a hidden directory beside the target, and renames the
directory when all is done. An interrupted restore can be resumed. The new database has a new
server incarnation and a new recovery epoch. So nothing that was sealed or said before can be
mistaken for something new. The number of its state (`state_generation`) goes on from that of the
backup, because the messages in the table `history` are numbered by it. The other relays learn of a
restore when the link is made (section 9): the edges of a restored coordinator take a complete new
copy. The database has all tracked rows except the sessions, the channels that are not registered,
and those about edges. Only an edge that an operator has locked out keeps a row, so that it stays
locked out. The bulk tables are empty, so each encrypted conversation is *frozen*: nobody can write
in it until one of its members makes a new group (section 8.4 of [Encrypted
conversations](encrypted-conversations.md#84-after-a-restore)). [Back up and
restore](operator-guide.md#back-up-and-restore) in the operator guide has the commands.

### 6.8 Change of keys

The master key and the guard key can be changed only by a restore. The login index can get a new
key without one, but not at once. Nothing stored says what a login name is, so an entry moves to
the new key only when somebody logs in to its account with the password. The change therefore has a
start and an end, both made while the relay is stopped (`runtime/src/daemon/login_index.rs`). In
between the relay uses two keys.

### 6.9 Room on the disk

Two amounts of space stay free. The *reserve* belongs to the operator: the larger one of
`storage.disk_reserve_bytes` and `storage.disk_reserve_percent` of the file system. The *growth* of
256 MiB is the most that one commit may take. The storage starts a commit only if both are free.
Deleting needs a commit too, so a relay with a full disk cannot free itself. The database file
hardly ever gets smaller, but free pages inside it are used again. A backup needs its own length
as well, so that a relay whose backups are on the same file system can still store something
afterwards.

## 7. Accounts, channels and history

This section says where to look. What clients send and get is in the [Client
protocol](client-protocol.md).

### 7.1 Clients

`client-wire/src/registration.rs` is the state machine of a connection: capabilities, an optional
login, `NICK` and `USER`, the welcome. It only says what has to be done next.
`runtime/src/registration.rs` and the files beside it do it. A registered client has a session with
a user ID, a nickname and a cloak. A nickname belongs to one session at a time.

### 7.2 Accounts

The account service is in `runtime/src/accounts.rs` and `runtime/src/accounts/`. It runs only on
the coordinator. A setting says who may create an account: everybody, people with an invitation, or
nobody (`accounts.registration`). A login takes two messages, and so does the creation of an
account:

- With a password, the client seals its messages for the coordinator. A crypto thread opens them,
  and the service finds the account by the keyed hash of the login name. An unknown login name gets
  a made-up answer that looks like a real one. The second message proves the password.
- A device gets a challenge and signs it. It also sends the newest roster that it knows. If this
  one is newer than that of the relay and signed by the root key, the relay takes it over.

What the service has to remember between the two messages is in memory only, for one minute, and is
used once. A new password, a new root key and the deletion of an account close the sessions that
the account has. Every account also has a *session generation*. A new password raises it, and a
login that had begun before is refused.

A deleted account loses all its rows at once. Only the keyed hash of its login name stays for 30
days, so that nobody else gets the name and is taken for the old owner. This row does not say which
account it was.

### 7.3 Channels and commands

`domain/src/model.rs` holds the state of plain chat, `domain/src/decision.rs` and the modules below
it the commands: who may give them (`authority.rs`), and what they change, by subject.
`domain/src/projection.rs` has what somebody may see, and `domain/src/persist.rs` the stored form.
`runtime/src/channels.rs` carries a command through: rates, plan, work for a crypto thread, lines
for the recipients. The lines are made in `runtime/src/mutation_render.rs` for changes and in
`runtime/src/query_render.rs` for questions.

A channel exists as long as somebody is in it, or it is *registered*: it then belongs to an account
and stays. When it ends, its rows go. Rights come from roles, in this order: member, voice,
half-operator, operator, administrator, owner. A registered channel always has an owner. The key of
a channel is stored only as an Argon2id hash.

### 7.4 History

The coordinator keeps the messages of a channel only if all of this is true: the network allows
history (`privacy.history_enabled`), the channel is registered and in the public list, and its owner
has turned it on for 1 hour, 24 hours or 7 days. The text is in the table `history`, an index of it
in memory (`runtime/src/state_core/history/mod.rs`). A question is answered page by page, and the
right to read is checked again before each page. The relay answers 256 questions at a time, for its
own clients and those of the edges together, and refuses others as busy. If the place for history is
full, new messages to these channels are refused. The relay never drops a kept message before its
time, also when the channel has ended. The rows of the messages need no row of the channel, and with
the last message nothing of the channel is left.

## 8. The service for encrypted conversations

The service is in `runtime/src/conversations.rs` and `runtime/src/conversations/`. It runs only on
the coordinator. Section 11 of [Encrypted conversations](encrypted-conversations.md#11-the-service)
has its requests, its answers and its limits. These words come from MLS:

- a **group** is what the devices of a conversation share: the list of its members, their public
  keys and the current secret, which the relay does not know;
- a **commit** changes the group, for example adds a device. It has nothing to do with a commit of
  the storage;
- with a **key package**, which a device leaves at the relay, others can add the device while it is
  away;
- with a **Welcome** a device that was added enters the group.

For each conversation the relay keeps a numbered **log**. Its entries are messages, commits, and
notes of the relay, for example that an account has unlinked a device. The relay cannot read
messages, but it checks each commit: whether it fits the current group, and whether the sender may
make this change (`conversations/src/check.rs`).

### 8.1 What is where

| Data | Memory | Table |
| --- | --- | --- |
| settings and participants of a conversation | always | `conversation` |
| state of the log, members and how far they have read | always | `conversation_state` |
| which key packages a device has | always | `conversation_state` |
| entries of the log | when read | `conversation_data` |
| groups and Welcomes | the last ones used, up to 32 MiB | `conversation_data` |
| key packages | when read | `key_package`, `one_time_key_package` |
| links for new devices | 15 minutes | never stored |

How far a device has read is the only change that is confirmed before it is stored. It reaches the
table within a minute, or with the next change of the members. If the relay ends before that,
entries only stay longer.

The relay does not keep an open MLS group. It stores the public part of each current group as
bytes, and a check reads them. So a check needs nothing but its input, and can run on any crypto
thread.

### 8.2 The way of a request

A request or an answer can have up to 640 KiB. It is cut into `CONV` lines, and these take turns
with lines of the chat, so that a large object does not hold up a message
(`runtime/src/connection/objects.rs`). The service carries out each request in steps
(`runtime/src/conversations/steps.rs`). A commit, for example, takes these:

1. The service reads the current group from the storage, if it is not in memory.
2. A crypto thread checks the commit against the group.
3. The service looks whether everything on which the check relied is still true, because others
   have gone on meanwhile. It does so after every wait.
4. One batch stores the entry of the log, the new group and the Welcomes.
5. After the receipt the client gets its answer, and the other devices of the conversation a notice.

For the order and the cost of requests these rules hold:

- The requests of one device are carried out one after the other, also if they come over several
  connections. Those of different devices do not wait for each other, except commits of the same
  conversation: one is checked at a time. The ones behind it usually turn out to be out of date,
  because the group has changed.
- Messages need no crypto thread, as the relay checks only their outer form. Up to 1,024 messages
  of different devices, at most 6 MiB, are stored in one batch. All other changes have a batch of
  their own.
- Every request takes units from the budget of its account, or of its session if there is no
  account, and some have limits of their own (`runtime/src/conversations/budgets.rs`). A message
  also takes a token from the buckets for the messages of plain chat (section 10.2).
  [Limits](encrypted-conversations.md#115-limits) has the numbers, which are constants in
  `conversations/src/limits.rs`.

A change of an account can change conversations as well. When a device is dropped from the roster
or an account is deleted, the consequences are part of the same batch
(`runtime/src/conversations/follow.rs`).

### 8.3 Upkeep and damaged rows

Once a minute the service looks through the conversations that have changed, and once an hour
through all (`runtime/src/conversations/upkeep.rs`). It deletes entries that every device has read,
that are too old, or for which there is no room
([Retention](encrypted-conversations.md#83-retention)). It also deletes expired key packages and
what is left of conversations that have ended. This work and the requests of clients take turns.

A damaged row of a bulk table has only this effect:

| Damaged | What happens |
| --- | --- |
| an entry | the log of the conversation begins behind it. Devices that still needed it join again |
| the group, its members, the state of the log | the conversation is frozen until it is replaced |
| a Welcome | it is forgotten, and its devices join without it |
| a one-time key package, or the list of them | it is lost, and the device uploads new ones |

The relay writes to its log that it has found damage, except for a single key package. A damaged
row of `conversation` or `key_package` stops the next start, like every tracked row.

The rows lie in pages of 4 KiB, and a larger row has pages of its own. If the rows of a damaged page
cannot be told apart, the storage refuses every read and every batch that comes to this page. In the
table `conversation_state`, which a start reads, such a page stops the next start, and
`arcd check-config` finds it before.

If the storage refuses a batch of the upkeep, the next ones change only one conversation each, or
delete the key packages of only one device. A conversation whose batch is refused as well waits for
the next minute, a device for the next hour. So a damaged page does not stop the upkeep of the
others. If the storage refuses messages, the next one to each of their conversations has a batch of
its own, until one is stored. So nobody has to wait for a conversation to which the storage adds
nothing.

## 9. Edges

An edge has the connections of its clients and one link to the coordinator. It dials the
coordinator at the addresses that its configuration names, one after the other. They are IP
addresses or onion services, never both (`config/src/cross.rs`), and an onion address is reached
through Tor or not at all (`runtime/src/federation/dial.rs`). So an edge never connects directly
because Tor fails. Both sides know the TLS key and the signing key of the other from their
configuration. The [Federation protocol](federation-protocol.md) has the handshake and the messages.

**What an edge keeps.** The coordinator sends each edge the sessions, channels, members and
accounts that its clients may know about, and later every change of them
(`domain/src/federation/projection.rs`). The edge has this copy in memory and in the table
`edge_projection`. It shows its clients the changes, but answers only a few questions by itself,
for example about the edge. It has no login data and no history of its own. A copy has at most
1,000,000 entries. The coordinator refuses what would add more, so an edge can always store its copy
and start with it again.

**The way of a line.** The edge sends the coordinator a request with the command. There it goes the
way of section 5.2, like a command of the coordinator's own clients, so the answers are the same
everywhere. The change, the result of the request and the events for all edges are in one batch.
When it is stored, every edge gets the events that concern its clients. The edge that has asked gets
the result after its events, so its copy has the change when it answers the client. The coordinator
carries out one request of an edge at a time. A request that arrives twice gets the stored result.
An event stays in the table `edge_outbox` until the edge has stored it and said so.
If the coordinator fails at a command through a fault of its own, the edge closes the connection of
this client, as the coordinator does with its own clients. The link goes on.

**Encrypted conversations.** The edge keeps nothing of them. It passes each complete request on as a
*call*, notes which client waits for the answer, and hands the answer on when it returns
(`runtime/src/federation/edge/calls.rs`). For the service on the coordinator a call is a request
like those of its own clients. The lines of calls, answers and notices take turns with the other
lines of the link (`runtime/src/federation/link/queue.rs`), so a large object does not hold up the
chat of the other clients. Nothing of this is stored or sent twice: a client whose request has no
answer looks into the log of the conversation.

**When the link breaks.** The edge answers all waiting commands and requests at once, and new ones
with the notice that the network is not available. Clients stay connected, except those that waited
for their session: it may exist already, and the edge does not know which it is. The coordinator
keeps the sessions of the edge for 120 seconds. If the link is back by then, the edge gets the
events that it has missed and declares its open connections again. If it was away for longer, the
coordinator has ended the sessions; the edge gets a complete new copy and closes its clients, who
connect again. The same happens if more events wait for the edge than
`limits.base_outbox_bytes_per_edge` and `limits.base_outbox_objects_per_edge` allow, and after a
restore of the coordinator: the greeting at the start of a link names the recovery epoch, and the
edge keeps the one of its copy.

If the link breaks before the edge uses the new copy, the edge gets another one over the next link,
unless it has stored all of the first one and the coordinator can still use that.

An operator can lock out an edge with `PEER QUARANTINE`. As soon as this is stored, the coordinator
ends the link and the sessions of the edge, and it refuses the edge until an operator gives the
command `PEER RESTORE`. After that the edge is like one that was away for too long.

The code is in `runtime/src/federation/`: `owner.rs` and `link.rs` have the sockets,
`coordinator/mod.rs` and `edge/mod.rs` the two roles, which run inside the state owner.

## 10. Limits and admission

Every input has a limit, and it is checked before memory is taken for it. The settings are in
[Configuration](configuration.md#limits); this section explains what they work on.

### 10.1 Memory and overload

`server.memory_budget_bytes` is divided once, at the start (`config/src/memory.rs`). Parts of it are
set aside for what is not counted, for two storage batches and for each crypto thread;
[Configuration](configuration.md#server) has the numbers. The rest is the *pool*.

Connections, waiting lines, queues, questions and large objects take a *permit* from the pool before
they take memory, and give it back when the memory is free (`runtime/src/budget/mod.rs`). A permit
covers all that a step needs, or the step does not begin. If there is no memory for a request of the
encrypted conversations, only this request fails. A connection of a client costs 64 KiB while it is
open, and 256 KiB more during the TLS handshake. If it becomes a WebSocket, this costs 64 KiB more
until the upgrade is over, and 56 KiB more while the connection is open. If the pool would be too
small for the listeners that are configured, the relay does not start.

A link between relays takes permits only for the calls, answers and notices of encrypted
conversations. For everything else it has limits of its own: 16 MiB for what it has received, and
`limits.federation_output_bytes` for what waits to be sent.

How full the pool is decides what is still accepted (`runtime/src/admission/overload.rs`). From 80%
on the relay refuses new guests and expensive questions, from 90% on new connections of clients and
new channels. From 95% on it closes the connections with the largest queues until the pool is below
85%. That does not free what waits for a link. So calls, answers and notices of encrypted
conversations only wait for a link while the pool is less than 80% full.

What the relay knows of the encrypted conversations is not in the pool, because it stays for good.
It is estimated for each of them (`runtime/src/conversations/state.rs`), and all together can take
half of what is set aside for the relay itself. A change that needs more is refused with `limit`.

### 10.2 Buckets

What somebody may do in a time is limited by token buckets (`runtime/src/admission/buckets.rs`).
There are eleven kinds; [Configuration](configuration.md#limitsratename) lists them. The relay to
which a client is connected takes one token for every line, except those of `CONV`. The relay that
carries the command out takes what the command costs besides, from all its buckets or from none. It
does so before it checks the rights, so a refused command costs its sender as much as another one
(`runtime/src/channels/rates.rs`). The keys of a `JOIN` count only when they are tried: the first
ones, as many as there are tokens for.

A channel has a bucket too, for the messages of all its members together. Only the messages of
those take tokens from it who may speak in the channel (`domain/src/decision/charges.rs`).
Otherwise anybody could silence a channel, and find out with an empty bucket that a hidden one
exists.

Addresses count as networks: /24 for IPv4 and /56 for IPv6. All clients that come through an onion
service share one bucket, because the relay cannot tell them apart. The state owner gets only the
network. The listener also counts the connections of one address (/64 for IPv6), and forgets it
with the last one (`runtime/src/admission/transport.rs`).

A full bucket is like one that was never used. Once a minute the relay forgets all that are full
again, and with them whom they counted for. So it knows a network without connections only as long
as one of its rates needs to recover, and a login name that somebody has tried as well. Their
memory comes back too, half of it each minute.

### 10.3 Queues and slow clients

What is sent to a client waits in its queue, by default up to 1 MiB
(`runtime/src/connection/queue.rs`). When something does not fit any more, the relay drops the
queue, sends a last line that names the reason, and closes the connection. It never leaves out a
line in between, because the client could not notice that.

A connection is also closed if nothing can be written to it for 30 seconds, or if its own lines
find no room for 30 seconds. An answer that is too long for the queue is sent in parts, each when
the client has read enough of the one before (`runtime/src/registration/long_answers.rs`).

After the last line the relay closes its side of the connection. It drops what the client still
sends, until the client closes its side too, for one second at most (`runtime/src/tls/mod.rs`). If
a socket is closed while something in it is unread, the operating system breaks the connection off,
and the client can lose the last lines.

### 10.4 New connections

A listener holds a free place for the connection before it accepts one, so waiting clients stay in
the queue of the operating system. It then checks the number of all connections, the memory and the
source. Whoever is refused is cut off before TLS begins and has cost no task
(`runtime/src/listener/mod.rs`). The TLS handshake has to be complete within 10 seconds. The
listener for edges has at most 64 places, and one address gets eight of them for connections that
have not shown the key of an edge yet (`runtime/src/federation/strangers.rs`). The operating system
has to allow enough open files for all configured connections; if not, the relay does not start and
refuses a reload (`runtime/src/daemon/open_files.rs`).

## 11. Administration, log and metrics

Nobody administers the relay from inside the chat. Operators use a listener of their own, a Unix
socket or TLS, log in with a signature, and sign every command. The [Administration
protocol](administration-protocol.md) has the bytes, [Give commands to a running
relay](operator-guide.md#give-commands-to-a-running-relay) the use. One task carries out the
commands of all operators, one after the other (`runtime/src/admin/owner.rs`).

The **audit log** is a chain of signed events in the table `audit`. Each event names the hash of
the one before. Every command that is carried out leaves an event, except `PING`. The event of a
command that changes the state is stored in the same batch as the change. A command that acts on
something else, for example closes a connection, writes an event before it acts and another one
with the outcome. If the relay stops in between, the next start completes the log. An outcome that
cannot be stored, because the disk is full, waits until it can, and no other command runs before
that. The start refuses a log that somebody has changed (section 6.6). A relay that finds out about
it while it runs refuses only the export and goes on. Signed summaries take the place of events that
are older than `moderation.audit_retention_days` (`runtime/src/admin/audit.rs`).

The **log** is a list of events with fixed fields (`runtime/src/observe/events.rs`). There is no
field for free text, so a message, a nickname, an address or a key cannot get into it. A thread of
its own writes one file for each hour and deletes old ones after `privacy.log_retention_hours`. If
its queue is full, events are dropped and counted; the chat never waits for the log. It leaves out
and counts also what a minute has said a thousand times, so that strangers cannot fill the disk.
[Read the log](operator-guide.md#read-the-log) explains the events.

**Metrics.** Operators read [figures](operator-guide.md#figures) with `STATS`: of connections,
memory, storage, links, queues, encrypted conversations and the last 60 seconds. The relay counts
nothing that no command shows. `INFO` says whether the relay is ready, which means that it has
started completely and an edge has its link, and whether it is alive, which means that the state
owner and the supervisor have moved lately. Nothing of this is on a public port.

## 12. Stopping, crashing, starting again

SIGTERM, SIGINT and the commands `DIE` and `RESTART` stop the relay in four phases. Each has a time
limit in the configuration (`runtime/src/supervisor/shutdown.rs`):

1. **Quiesce**: the listeners accept nobody any more, and nothing new is begun. TLS handshakes that
   are not complete are given up.
2. **Drain**: started work is finished. A command that still waits for a channel key is refused,
   because nothing is changed any more. The clients read that the server is shutting down.
3. **Flush**: all lines are written, and all sessions end. Whoever has not read the last lines after
   half of the time is cut off, so that no client can hold up the stop.
4. **Stop**: the remaining tasks end, the database is closed, and the log is written out.

A phase that takes too long is cut off, and the next one begins. The relay then ends with the exit
code 1. If it was the last phase, something still runs, perhaps because a disk does not answer. Then
the process ends without it, with 70. The next start closes the sessions that are still open. A
second signal goes on to the last phase at once.

SIGHUP and the command `REHASH` do not stop the relay but read the configuration again
(`runtime/src/daemon/reload.rs`). A blocking thread reads and checks all files while the chat goes
on. Then the state owner puts all new settings into effect in one step between two others
(`runtime/src/state_core/reload.rs`). If something is wrong, all old ones stay. [What a reload
changes](configuration.md#what-a-reload-changes) says what needs a restart. A relay that is starting
does the reload when it runs. One that is about to stop gives it up, as its next start reads the
configuration anyway.

A relay that is killed has stored every change of which a client was told (section 5.3), and the
next start needs no repair by hand. A panic ends the process at once, because nobody knows what
state it has left behind. The message of the panic is not printed, as it could contain something of
a client (`runtime/src/supervisor/panic.rs`). There is one exception: if the check of a request for
an encrypted conversation panics, only this request is refused, and the log has the event
`conversation_check_failed`.

| Exit code of `arcd` | Meaning |
| ---: | --- |
| 0 | the command has succeeded, or the relay has stopped in an orderly way |
| 1 | the command was refused or failed, or the relay did not start, go on or stop as it should |
| 2 | only `check-config`: the relay would start, but a protection by the system is missing |
| 3 | something went wrong, but all or a part of the work is done, or nobody can tell |
| 70 | the relay has crashed, or its last phase took too long |
| 75 | the relay has stopped because of `RESTART` and wants to be started again |

Only `init`, `admin`, `storage restore` and `storage login-index-rotate-start` and `-finish` end
with 3. The unit in `deploy/systemd/arcd.service` starts the relay again after 1, 70 and 75, not
after 0. It also does so if SIGHUP ends the relay. That can only happen in the first moment of a
start, while the relay reads its configuration.

## 13. Rules that always hold

A change of the code must keep these rules. Behind each stand the files that enforce it and, after
the semicolon, a test that notices a mistake.

### 13.1 Connections and input

- **Only operators on the same machine speak to the relay without TLS 1.3.**
  `transport/src/tls.rs`, `runtime/src/listener/mod.rs`; `transport/tests/stream.rs`
- **Another relay is known by its TLS key and by its signature.**
  `runtime/src/federation/hello.rs`; `runtime/tests/federation_link/hello.rs`
- **Input has a limit before memory is taken for it, and no input makes a parser panic.** The wire
  crates, `auth`, `admin` and `conversations`; the fuzz targets (section 14)
- **Memory is reserved before it is used.** `runtime/src/budget/mod.rs`;
  `runtime/tests/idle_connection_memory.rs`
- **A client that stays connected misses no line.** `runtime/src/connection/queue.rs`,
  `runtime/src/state_core/fanout.rs`;
  `a_client_with_a_full_queue_is_closed_and_one_that_has_left_gets_nothing`

### 13.2 Identity and privacy

- **Rights come from identifiers, never from names or addresses.**
  `domain/src/decision/authority.rs`;
  `a_role_in_a_registered_channel_belongs_to_the_account`
- **The state owner never gets a complete address.** `runtime/src/listener/mod.rs`;
  `the_relay_learns_the_network_of_a_client_and_nothing_of_one_behind_tor`
- **A login name is stored only as a keyed hash.** `storage/src/login_index.rs`;
  `storage/tests/storage/login_index.rs`
- **An unknown login name is answered like a known one.** `runtime/src/accounts/password.rs`;
  `a_login_says_nothing_about_who_has_an_account`
- **Only the coordinator has the keys of the accounts.** `config/src/cross.rs`;
  `only_the_coordinator_has_the_keys_of_the_account_service`
- **A hidden channel is answered like one that does not exist.** `domain/src/projection.rs`;
  `testkit/tests/domain/hidden_channels.rs`
- **An edge is told only what its clients may know.** `domain/src/federation/projection.rs`;
  `testkit/tests/federation_model/main.rs`
- **An onion address is reached through Tor or not at all.** `runtime/src/federation/dial.rs`;
  `federation_has_its_keys_its_way_and_its_peers`

### 13.3 State and storage

- **A plan is applied once, and only to the revision for which it was made.**
  `domain/src/decision/mutation.rs`;
  `a_command_holds_only_for_its_own_session_and_the_present_state`
- **One nickname belongs to one session.** `domain/src/decision/people.rs`;
  `a_client_whose_nickname_is_taken_in_the_last_moment_chooses_another`
- **A registered channel has an owner.** `domain/src/decision/channel_modes.rs`;
  `the_only_owner_of_a_channel_cannot_delete_the_account`
- **A new password, a new root key and a deletion end the open sessions of an account.**
  `domain/src/decision/accounts.rs`; `server/tests/arcd/accounts/passwords.rs`
- **A deleted account and an ended channel lose their rows at once**, except for those in sections
  7.2 and 7.4. `runtime/src/state_core/durable.rs`;
  `a_deleted_account_and_an_ended_channel_lose_all_their_rows`
- **Nobody hears of a change before it is stored**, except for how far a device has read (section
  8.1). `runtime/src/state_core/storing.rs`; `what_a_relay_has_accepted_survives_its_end`
- **An unknown outcome ends the process.** `runtime/src/state_core/storing.rs`;
  `runtime/src/state_core/tests/completion_exits.rs`
- **No row of an account or a conversation is deleted for its age while the clock is not trusted.**
  `runtime/src/state_core/timers.rs`; `a_clock_that_jumped_deletes_nothing`
- **A commit is there completely or not at all.** `storage/src/engine/commit.rs`;
  `every_commit_fault_reopens_to_exact_prior_or_successor_state`
- **What the storage has answered survives a power failure.** `storage/src/redb_store/writing.rs`;
  `after_a_power_failure_everything_answered_is_there_and_the_storage_goes_on`
- **A row is used only after it was opened with all that is bound to it.** `storage/src/sealed.rs`;
  `sealed_record_codec_rejects_every_binding_and_envelope_mismatch`
- **No nonce is drawn before it is reserved on the disk.** `storage/src/engine/steps.rs`;
  `storage/src/engine/tests/nonces.rs`
- **The relay starts only with complete and current tracked rows**, except for the older copies that
  section 6.5 names. `storage/src/engine/ledger.rs`, `storage/src/recovery.rs`;
  `storage/tests/storage/guard_reopen.rs`
- **A restored database begins a new life of the relay.** `storage/src/restore.rs`;
  `runtime/tests/offline/restore.rs`
- **What ends or is deleted needs no room below the limits of the storage.**
  `storage/src/mutation.rs`; `a_full_database_takes_what_does_not_make_its_rows_larger`
- **No commit begins without room for its largest growth beside the reserve.**
  `storage/src/platform.rs`; `a_bulk_batch_without_disk_space_changes_nothing`

### 13.4 Operation

- **A wrong configuration is refused before a listener opens.** `config/src/cross.rs`;
  `a_check_refuses_everything_that_would_stop_a_start`
- **Nobody administers the relay from inside the chat.** `client-wire/src/registration_command.rs`;
  `a_client_does_not_have_the_commands_of_operators`
- **Only the listed operators get through the listeners for administration.**
  `runtime/src/listener/mod.rs`; `runtime/tests/listener/administration.rs`
- **What an operator has done is in the audit log before the operator reads the answer.**
  `runtime/src/admin/commands.rs`; `runtime/src/admin/tests/recording.rs`
- **A relay signs backups and the audit log only with keys that count today.**
  `runtime/src/daemon/prepare.rs`; `runtime/src/daemon/tests/signers.rs`
- **The log has only events of a fixed list.** `runtime/src/observe/events.rs`;
  `every_log_line_names_a_registered_event`

## 14. Tests

`scripts/check` runs all checks, `scripts/check tests` only the tests.
[CONTRIBUTING.md](../CONTRIBUTING.md) lists them and the tools that they need. While you work, test
single crates, for example with `cargo nextest run -p agenc-relay-storage`. There are these kinds
of tests:

- **Unit tests** stand beside the code, in the same file or in a directory `tests` of the module.
  The tests in the directory `tests` of a crate use only its public side. `domain` gets most of its
  tests from `testkit/tests/domain/`, because they need the states that `testkit` builds.
- **Tests with faults** stop the storage at each step of a commit, a checkpoint or a backup
  (`storage/tests/storage/faults.rs`) or of a restore (`storage/src/restore/tests.rs`), and look
  what the next start finds.
- **Power failures.** `storage/src/engine/tests/power_failure.rs` notes everything that a long run
  of the storage does to its files. From that it builds the files that a loss of power could leave
  at any moment, with a random part of what was written since the last flush, and starts with them.
  Up to four failures follow each other. All but the last can also be the end of the process alone,
  or a flush that the disk refuses. Then the next start sees changes that the disk can still lose or
  has lost already.
- **Tests with real processes** start `arcd`, alone or as a coordinator with two edges, connect as
  clients and operators, cut links, kill nodes and start them again (`server/tests/arcd/`).
- **Random lives** compare the relay with a small model of it.
  `runtime/src/conversations/tests/random.rs` sends random requests of devices with real keys to
  the service for encrypted conversations, restarts it and lets it crash in between, and expects
  what the model in `testkit/src/chats.rs` says. In `conversations/tests/random.rs` the members of
  a channel cheat in every way that the relay cannot see, and the channel has to come back.
  `testkit/tests/domain/model.rs` compares random commands of plain chat with a model of who may do
  what. In `server/tests/arcd/federation/random.rs` people talk on three running relays while links
  are cut and relays are stopped, killed and locked out. Nobody may miss a message or read one
  twice, and in the end all relays have to say the same.
- **A second MLS library.** The relay and the usual client share OpenMLS, so tests with these two
  alone do not see a mistake that both make. `interop` is a client with mls-rs that follows
  [Encrypted conversations](encrypted-conversations.md) and not the code of the usual client. In
  its tests devices of both kinds make, judge and read every kind of object and live random lives
  together, and in `server/tests/arcd/chats/libraries.rs` they talk through a running relay. They
  prove that groups, commits and messages are what the document and RFC 9420 say, and not only
  what OpenMLS makes of it. They prove nothing about the formats of `conversations` itself, such
  as those of requests, policies and rosters, because both clients use them.
- **All short histories** of a coordinator with two edges, up to five actions each, are tried by
  `testkit/tests/federation_model/main.rs`.
- **Fuzz targets** give random bytes to every parser and to the state machines behind them
  (`fuzz/fuzz_targets/`). `scripts/fuzz` runs each of them 10,000 times.

A single fuzz target can run longer, and an input that breaks it stays in `fuzz/artifacts/`. A
longer run of the random lives takes the number of the first life, how many, and how many steps
each has. `runtime`, `interop` and `server` have such a run, and in that of `server` each step is a
fault of a link or a relay. That of `storage` takes the first two numbers, and in each of its lives
the power fails more than a thousand times:

```sh
RUNS=1000000 scripts/fuzz client_commands
FROM=5000 LIVES=100 STEPS=2000 cargo nextest run -p agenc-relay-runtime \
  --run-ignored only the_same_for_longer
FROM=5000 LIVES=100 cargo nextest run -p agenc-relay-storage \
  --run-ignored only the_same_for_longer
```

**Measurements** print figures. They run only when you ask for them, because they take a while and
need a release build and a computer that has nothing else to do:

| Where | What it measures |
| --- | --- |
| `server/tests/arcd/measure.rs` | how fast 240 people talk, in clear and encrypted |
| `runtime/tests/idle_connection_memory.rs` | the memory of clients that only stay connected |
| `runtime/src/federation/edge/tests/many_connections.rs` | what thousands of clients cost an edge |
| `runtime/src/federation/coordinator/tests/many_connections.rs` | what they cost its coordinator |
| `runtime/src/conversations/tests/memory.rs` | the memory of encrypted chats |
| `storage/tests/storage/speed.rs` | how many batches are stored in a second |
| `conversations/tests/measure.rs` | the time and the size of groups and commits |

```sh
cargo nextest run --release -p agenc-relay-server --test arcd \
  --run-ignored only --no-capture measure
```

This relay keeps its data in `XDG_RUNTIME_DIR` if that is set, which is memory. To measure a disk,
unset it and let `TMPDIR` name a directory there.
