# Configuration

A relay reads one file, `/etc/arcd/config.toml` in an installed package. `arcd init` writes it, with
a comment at most settings. This document lists all settings. The
[operator guide](operator-guide.md) says what to do with them.

- [The file](#the-file)
- [Files and directories that it names](#files-and-directories-that-it-names)
- [Three small files](#three-small-files)
- [Settings](#settings)
- [Rules between settings](#rules-between-settings)
- [What a reload changes](#what-a-reload-changes)

## The file

The file is written in TOML and has at most 1 MiB. It has the line `config_version = 1` and ten
tables, which all have to be there: `[network]`, `[server]`, `[listeners]`, `[federation]`,
`[storage]`, `[accounts]`, `[conversations]`, `[limits]`, `[privacy]` and `[moderation]`. A setting
that is left out has its default. `[conversations]`, `[limits]` and `[privacy]` may be empty.

With a mistake in the file the relay does not start. A key that it does not know is a mistake too.
`arcd check-config` prints the mistakes with the names of their settings. It checks one thing after
the other, so it can find more when these are corrected.

IDs, hashes and keys are written in base64url without `=`. The tables below use these words:

- **ID**: 16 random bytes, which are 22 characters.
- **hash**: the SHA-256 hash of a public key, which has 43 characters. `arcd identity` prints those
  of a relay.
- **label**: 1 to 32 letters, digits, `.`, `_` and `-`.
- **DNS name**: a lowercase name with a dot, at most 253 characters. The name of a relay has at most
  127. An IPv4 address counts as a name.
- **file**, **directory**: a path without `.` and `..`. A relative path starts at the directory of
  the configuration file.

## Files and directories that it names

### Secrets

Each secret is a file of its own. `arcd init` makes most of them, in `keys` below `data_dir`:

| Setting | Bytes | File from `arcd init` |
| --- | ---: | --- |
| `storage.master_key_file` | 32 | `storage-master.key` |
| `storage.rollback_guard_key_file` | 32 | `rollback-guard.key` |
| `storage.login_index_key_file` | 32 | `login-index-g1.key` |
| `storage.login_index_previous_key_file` | 32 | none; it is the login index key used before |
| `storage.backup_signing_private_key_file` | 64 | `backup-signing.key` |
| `moderation.audit_signing_private_key_file` | 64 | `audit-signing.key` |
| `federation.signing_private_key_file` | 64 | `federation-signing.key` |
| `federation.tls_private_key_file` | 32 | `federation-tls.key` |
| `tls_private_key_file` of a client listener | 32 | `client-tls.key`, `onion-tls.key` |
| `tls_private_key_file` of the `admin_tls` listener | 32 | none; you make it |
| `accounts.account_service_private_key_file` | 32 | `account-service.key` |
| `accounts.invitation_key_file` | 32 | `invitation.key` |
| `accounts.opaque_server_setup_file` | 128 | `opaque-server-setup.key` |
| `accounts.opaque_fake_credential_key_file` | 32 | `opaque-fake-credential.key` |
| `accounts.access_token_key_file` | 32 | none; you make it |

A file that you make consists of random bytes. Only a coordinator has the four files from
`account-service.key` to `opaque-fake-credential.key`. For a certificate from an authority
`tls_private_key_file` names the PEM or DER file that belongs to it, with at most 16,384 bytes.

Every secret has exactly the length in the table and the mode 0600. It belongs to the account of the
relay. It is neither a link nor a file with a second name (a hard link). No directory above it is a
link, only the owners of these directories can write to them, and the relay can enter them. It is
not in `state_dir`, `backup_dir` or `runtime_dir`. No other secret has the same bytes, except that
client listeners may share a TLS key.

### Other files and directories

These files hold no secrets. They belong to root or to the account of the relay, only the owner can
write to them, and the relay can read them. What is said above about links and directories holds for
them too:

- `backup_trust_manifest_file` in `[storage]` and `audit_trust_manifest_file` in `[moderation]` list
  the public keys that may sign backups and the audit log. `arcd init` makes them in `trust` below
  `data_dir`. The operator guide shows
  [their format](operator-guide.md#the-keys-for-backups-and-for-the-audit-log).
- `tls_certificate_file` has at most 65,536 bytes.
- `motd_file` and `public_info_file` in `[privacy]` are UTF-8 text of at most 65,536 bytes and 256
  lines, without control characters other than tabs. Clients get the first one when they connect and
  with `MOTD`, and the other one with `INFO` and `ADMIN`. A line of more than 8,192 bytes reaches
  them in several pieces, and an empty one as a space.

`data_dir`, `runtime_dir`, `state_dir` and `backup_dir` have to exist, and only the owner can write
to them. The last two need exactly the mode 0700, and the directory of a Unix socket exactly 0750.
`arcd init` makes those that do not exist. Run by root it makes only the last two, because the
[installation](../deploy/README.md#install) has made the others. The log is in `logs` below
`data_dir`, with the mode 0700. If this directory is missing, a start makes it, and then `data_dir`
has to belong to the account of the relay. `state_dir`, `backup_dir`, the directory of a socket and
`logs` always have to, and the relay has to be able to write there. The packaged service can do that
only in the directories that its [unit names](../deploy/README.md#install). `state_dir` and
`backup_dir` need a local file system, ext4 or XFS; NFS does not do.

## Three small files

### A single relay

This configuration is complete. Every default is left out:

```toml
config_version = 1

[network]
network_id = "y87AKkE2_Kk8M-leI_5c-8Ikz1fXgoUrR2_0TwhUJsE"
display_name = "Example"
role = "coordinator"
coordinator_server_id = "kc1qlSTFZfmriOPIKRLUhA"
dns_name = "chat.example"
dns_tls_spki_sha256 = "8aEtdEnJZfjZFMIubQFZvTXK4NNsg1VfOw209X3vGVI"

[server]
server_id = "kc1qlSTFZfmriOPIKRLUhA"
name = "chat.example"
data_dir = "/var/lib/arcd"
runtime_dir = "/run/arcd"

[[listeners.endpoint]]
name = "public-tls"
enabled = true
purpose = "client_tls"
bind = "192.0.2.7:6697"
max_connections = 50000
tls_private_key_file = "/var/lib/arcd/keys/client-tls.key"

[[listeners.endpoint]]
name = "admin-local"
enabled = true
purpose = "admin_local"
bind = "/run/arcd/admin.sock"
max_connections = 4
allowed_uids = [0]

[federation]
enabled = false

[storage]
state_dir = "/var/lib/arcd/state"
master_key_file = "/var/lib/arcd/keys/storage-master.key"
rollback_guard_key_file = "/var/lib/arcd/keys/rollback-guard.key"
login_index_key_file = "/var/lib/arcd/keys/login-index-g1.key"
backup_dir = "/var/lib/arcd/backups"
backup_signing_private_key_file = "/var/lib/arcd/keys/backup-signing.key"
backup_trust_manifest_file = "/var/lib/arcd/trust/backup-trust.toml"

[accounts]
account_service_public_key = "<1,622 characters>"
account_service_private_key_file = "/var/lib/arcd/keys/account-service.key"
invitation_key_file = "/var/lib/arcd/keys/invitation.key"
opaque_server_setup_file = "/var/lib/arcd/keys/opaque-server-setup.key"
opaque_fake_credential_key_file = "/var/lib/arcd/keys/opaque-fake-credential.key"

[conversations]
[limits]
[privacy]

[moderation]
audit_signing_private_key_file = "/var/lib/arcd/keys/audit-signing.key"
audit_trust_manifest_file = "/var/lib/arcd/trust/audit-trust.toml"

[[moderation.operator]]
operator_id = "7Z5SygXELSMnlY0wKzeqoA"
signing_key_fingerprint = "fstB34b_DbfdRuBHQvEq4hqZnJ1FTvLFtu-hx1cYRi4"
local_uids = [0]
permissions = ["observe", "configure", "sessions", "accounts", "channels", "federation", "backup",
  "audit", "process"]
enabled = true
```

### A coordinator

The coordinator of a network also has a listener for the other relays, and a table for each of them:

```toml
[[listeners.endpoint]]
name = "federation"
enabled = true
purpose = "federation"
bind = "192.0.2.7:7000"
max_connections = 64

[federation]
enabled = true
signing_private_key_file = "/var/lib/arcd/keys/federation-signing.key"
tls_private_key_file = "/var/lib/arcd/keys/federation-tls.key"

[[federation.peer]]
server_id = "sGCbvWTF5E-m4rhi8yd_Ww"
server_name = "north.example"
role = "edge"
signing_key_fingerprint = "fxqQstQSkBg9uQlH2iz2mO3WJf26BfwZjE9oMGWB27A"
tls_spki_sha256 = "QX4IY0UooYuc_eYZjZo4PPoq3wJA0ebU7xpOLXpMo8s"
enabled = true
```

### An edge

An edge has a `server_id`, a name, keys and operators of its own. `[federation]` is as on the
coordinator. `[accounts]` has only `account_service_public_key`, with the value of the coordinator.
These two tables tell the edge who the coordinator is:

```toml
[network]
network_id = "y87AKkE2_Kk8M-leI_5c-8Ikz1fXgoUrR2_0TwhUJsE"
display_name = "Example"
role = "edge"
coordinator_server_id = "kc1qlSTFZfmriOPIKRLUhA"
dns_name = "north.example"
dns_tls_spki_sha256 = "adqBx91rEw8tsRYN4dQA7j9BEAAreQHZ03qsfcl-TJ8"

[[federation.peer]]
server_id = "kc1qlSTFZfmriOPIKRLUhA"
server_name = "chat.example"
role = "coordinator"
signing_key_fingerprint = "myCN212Cjc8UPlPxHWo9fjxzqEaX375FeKWdaJ6TzmY"
tls_spki_sha256 = "s5M4NPXIv2biXJSw_N-1MXcBGNSx8gbC4AJHEQsMHWA"
endpoints = ["tcp:192.0.2.7:7000"]
enabled = true
```

## Settings

The default "required" means that the setting has to be in the file, "none" that it may be absent.
"Change" says when the relay takes a new value:

| Word | A new value counts |
| --- | --- |
| reload | after a [reload](#what-a-reload-changes) or a restart |
| restart | after a restart. A reload is refused |

### `[network]`

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `network_id` | 43 characters | required | restart | the identity of the network |
| `display_name` | label | required | reload | the name of the network for clients |
| `role` | `coordinator`, `edge` | required | restart | who keeps the accounts and channels |
| `coordinator_server_id` | ID | required | restart | the `server_id` of the coordinator |
| `dns_name` | DNS name | none | restart | the name at which clients connect |
| `dns_port` | 1..65535 | 6697 | restart | the port at that name |
| `dns_tls_spki_sha256` | hash | none | restart | the relay's own TLS key at that name |
| `onion_address` | 56 characters and `.onion` | none | restart | address of the onion service |
| `onion_port` | 1..65535 | 6697 | restart | the port of the onion service |
| `onion_tls_spki_sha256` | hash | none | restart | the TLS key that clients find there |

- One relay of a network is the coordinator. A single relay is a coordinator too, and its
  `coordinator_server_id` is its own `server_id`. All relays of a network have the same
  `network_id`, `display_name` and `coordinator_server_id`. Nothing checks the `display_name`.
- The `dns_` and `onion_` settings tell clients where to connect: `arcd print-onboarding` and every
  invitation contain them. They open nothing; `bind` of a listener does that. The port may differ
  from the one in `bind`, for example behind a firewall that forwards it.
- A client that knows the hash accepts only the TLS key with this hash. Without
  `dns_tls_spki_sha256` it trusts the authority that signed the certificate. An onion address always
  needs its hash.

### `[server]`

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `server_id` | ID | required | restart | the identity of this relay |
| `name` | DNS name | required | restart | the name of this relay in the chat |
| `data_dir` | directory | required | restart | holds `state_dir` and `logs` |
| `runtime_dir` | directory | required | restart | for the sockets |
| `memory_budget_bytes` | 536870912..1099511627776 | 6442450944 | restart | memory, see below |
| `tokio_worker_threads` | 2..128 | 4 | restart | threads for connections |
| `crypto_worker_threads` | 1..128 | 4 | restart | threads: logins, channel keys, encrypted chats |
| `quiesce_seconds` | 1..30 | 5 | reload | shutdown: nothing new is accepted |
| `drain_seconds` | 1..60 | 20 | reload | shutdown: what has begun is finished |
| `flush_seconds` | 1..30 | 10 | reload | shutdown: clients have half of it to read the last lines |
| `stop_seconds` | 1..30 | 5 | reload | shutdown: everything ends |
| `require_locked_secrets` | `true`, `false` | `false` | restart | start only with locked memory |

- The relay divides `memory_budget_bytes` when it starts. An eighth, but at least 256 MiB, is for
  the relay itself, half of it for [encrypted chats](operator-guide.md#encrypted-chats). 112 MiB are
  for the storage, and 72 MiB for each of the `crypto_worker_threads`. The rest is the pool for
  connections, requests and answers: 4.9 GiB with the defaults.
- The shutdown has four phases. Each may take so many seconds, and ends early when nothing is left
  to do. A relay that is no edge closes the sessions of all its clients within `flush_seconds`. With
  tens of thousands of clients that can take longer than ten seconds, so raise it there. Else the
  relay ends with the exit code 1, and the next start closes the rest.
- The relay locks its memory, so that no key gets into the swap space. If the operating system does
  not allow that, the relay writes `event=hardening_warning` into the log. With
  `require_locked_secrets = true` it does not start.

### `[[listeners.endpoint]]`

One table for each listener, 1 to 16.

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `name` | label | required | restart | a name of your choice |
| `enabled` | `true`, `false` | required | restart | whether the relay opens it |
| `purpose` | see below | required | restart | who connects here |
| `bind` | see below | required | restart | where the relay listens |
| `max_connections` | 1 or more | required | reload | connections at the same time; more wait |
| `tls_private_key_file` | file | required | restart | the TLS key |
| `tls_certificate_file` | file | none | reload | the chain from an authority |
| `allowed_origins` | 0..64 origins | empty | reload | web pages that may connect |
| `allow_missing_origin` | `true`, `false` | `false` | reload | whether an origin may be missing |
| `allowed_uids` | 1..64 user IDs | required | restart | local users that may connect |
| `allowed_gids` | 0..64 group IDs | empty | restart | local groups that may connect |

| `purpose` | `bind` | Who connects |
| --- | --- | --- |
| `client_tls` | address and port | clients |
| `client_wss` | address and port | browsers, with WebSocket |
| `client_onion` | path of a socket | Tor, which forwards the clients of an onion service |
| `federation` | address and port | the edges of a network, to their coordinator |
| `admin_local` | path of a socket | operators on this machine |
| `admin_tls` | address and port | operators on other machines |

- The `tls_` settings belong to the client listeners and to `admin_tls`, the two about origins to
  `client_wss`, and those about users and groups to `admin_local`. Elsewhere they are a mistake.
- An address is one IP address of this machine, not a wildcard such as `0.0.0.0`. An IPv6 address
  has brackets: `[2001:db8::7]:6697`.
- How many connections can wait at an address is up to the system: on Linux `net.core.somaxconn`,
  usually 4,096. After a start all clients come back at once. A client that finds no room gets no
  answer and tries again after a second or more.
- The path of a socket has at most 107 bytes. A start replaces an old socket that is still there,
  but no other file, and no socket at which another program listens.
- Without `tls_certificate_file` the relay makes its certificate itself, with an ML-DSA-65 key from
  the 32 bytes in `tls_private_key_file`. With it, both files come from the authority. A reload
  takes a renewed certificate together with its new key, if `tls_private_key_file` still names the
  same file. It refuses to add or to remove the certificate.
- An origin is `https://<host>` or `https://<host>:<port>`, in lowercase and exactly as the browser
  sends it. A browser leaves out the port 443, so `https://chat.example:443` is a mistake. It sends
  an IPv6 address in its short form: `https://[2001:db8::7]`.

### `[federation]`

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `enabled` | `true`, `false` | `true` | restart | whether this relay is in a network |
| `signing_private_key_file` | file | none | restart | signs what goes to other relays |
| `tls_private_key_file` | file | none | restart | the TLS key for other relays |
| `tor_socks_endpoint` | loopback address, path | none | restart | the SOCKS port or socket of Tor |
| `connect_timeout_seconds` | 1..30 | 10 | restart | how long an attempt to connect takes |

- A single relay needs `enabled = false`. With `true` both files are required.
- `tor_socks_endpoint` is required if another relay has an onion address. Example:
  `127.0.0.1:9050`.

### `[[federation.peer]]`

One table for each relay that this one is linked to, at most 64. `arcd identity` prints the table
that belongs into the configuration of the other side.

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `server_id` | ID | required | restart | the `server_id` of the other relay |
| `server_name` | DNS name | required | restart | its `name` in `[server]` |
| `role` | `coordinator`, `edge` | required | restart | its role |
| `signing_key_fingerprint` | hash | required | restart | the key with which it signs |
| `tls_spki_sha256` | hash | required | restart | its TLS key |
| `endpoints` | 0..8 addresses | empty | restart | where it listens for this relay |
| `enabled` | `true`, `false` | required | restart | whether a link is allowed |

An address in `endpoints` is `tcp:<IP address>:<port>` or `onion:<56 characters>.onion:<port>`. Only
an edge names addresses, those of its coordinator, because the edges make the connections.

### `[storage]`

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `state_dir` | directory | required | restart | the database |
| `master_key_file` | file | required | restart | encrypts the database and the backups |
| `rollback_guard_key_file` | file | required | restart | detects an old copy of the database |
| `login_index_key_file` | file | required | restart | for the keyed hash of login names |
| `login_index_previous_key_file` | file | none | restart | only while that key is replaced |
| `backup_dir` | directory | required | restart | where the relay writes backups |
| `backup_signing_private_key_file` | file | required | restart | signs backups |
| `backup_trust_manifest_file` | file | required | restart | the public keys for backups |
| `database_max_bytes` | 1073741824..1099511627776 | 85899345920 | reload | most stored data |
| `backup_max_bytes` | 1073741824..1099511627776 | 107374182400 | reload | the largest backup |
| `disk_reserve_bytes` | 67108864..1099511627776 | 1073741824 | restart | space that stays free |
| `disk_reserve_percent` | 1..25 | 5 | restart | the same in percent of the file system |
| `integrity_checkpoint_manifests` | 10000..1000000 | 100000 | reload | changes between two checks |

- The larger of the two reserves counts. The relay stores something only if 256 MiB more are free.
- After `integrity_checkpoint_manifests` changes the relay
  [checks the whole database](operator-guide.md#the-check-of-the-whole-database), at the latest
  after 750,000.
- A reload does not lower a maximum below what the database or a backup has already. A restart does,
  and the relay then [makes room by itself](operator-guide.md#the-disk-and-the-database).

### `[accounts]`

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `registration` | `open`, `invite`, `closed` | `invite` | reload | who can create an account |
| `account_service_public_key` | 1,622 characters | required | restart | clients seal logins to it |
| `account_service_private_key_file` | file | none | restart | opens what clients sealed |
| `invitation_key_file` | file | none | restart | makes and checks invitations |
| `opaque_server_setup_file` | file | none | restart | the relay's part of every password |
| `opaque_fake_credential_key_file` | file | none | restart | for logins that do not exist |
| `access_token_key_file` | file | none | restart | a password for the whole relay |
| `allow_guests` | `true`, `false` | `true` | reload | whether guests can connect |
| `default_public_presence` | `true`, `false` | `false` | reload | for new accounts, see below |
| `default_allow_guest_dm` | `true`, `false` | `false` | reload | for new accounts, see below |
| `default_direct_messages` | `allow`, `contacts`, `deny` | `allow` | reload | for new accounts |
| `max_contacts` | 1..1000 | 1000 | reload | contacts of an account |

- With `open` everybody can create an account, with `invite` only who has an invitation, and with
  `closed` nobody. If the relay has an onion address and no `dns_name`, the default is `closed`.
- A coordinator needs the four files from `account_service_private_key_file` to
  `opaque_fake_credential_key_file`, the one for invitations only with `invite`. An edge must not
  have them. All relays of a network have the same `account_service_public_key`.
- With `access_token_key_file` a client has to send the bytes of the file, in base64url, with `PASS`
  before it can register. No invitation and no text of `arcd print-onboarding` contains them, so
  tell people what `basenc --base64url <file> | tr -d =` prints.
- The `default_` settings are copied into a new account, and its owner can change them later:
  whether others see that the account is online, who can write to it, and whether guests can.

### `[conversations]`

What the relay keeps of [encrypted chats](operator-guide.md#encrypted-chats).

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `retention_days` | 1..365 | 30 | reload | days until a message is deleted |
| `conversation_max_bytes` | 1048576..549755813888 | 268435456 | reload | for one chat |
| `total_max_bytes` | 1048576..549755813888 | 42949672960 | reload | for all chats together |

### `[limits]`

A lower limit ends nothing that exists; it only refuses what comes next. A reload changes all limits
but the three with "restart".

| Setting | Value | Default | What it limits |
| --- | --- | --- | --- |
| `client_connections` | 1..250000 | 50000 | connections of all client listeners |
| `tls_handshakes` | 1..16384 | 1024 | TLS handshakes at the same time |
| `direct_connections_per_address` | 1..256 | 16 | for an IPv4 address or an IPv6 /64 |
| `sessions_per_account` | 1..32 | 8 | sessions without a device key |
| `channels_per_session` | 1..256 | 64 | channels that a session has joined |
| `members_per_channel` | 1..65535 | 4096 | members of a channel |
| `channels` | 1..1000000 | 100000 | channels of the network |
| `invites_per_channel` | 1..4096 | 256 | open invitations into one channel |
| `invites_per_principal` | 1..256 | 32 | open invitations for one person |
| `invites_global` | 1..1000000 | 100000 | open invitations into all channels |
| `requests_per_connection` | 1..128 | 32 | lines that are read but not yet answered |
| `response_batches_per_connection` | 1..16 | 4 | lines that wait for a client, times 1,024 |
| `response_batch_bytes` | 65536..262144 | 65536 | an answer that is sent at once |
| `client_output_bytes` | 262144..4194304 | 1048576 | bytes that wait for a client |
| `federation_output_bytes` | 8388608..67108864 | 16777216 | output that waits for a link; restart |
| `base_outbox_bytes_per_edge` | 16777216..1073741824 | 268435456 | unconfirmed events; restart |
| `base_outbox_objects_per_edge` | 1024..262144 | 65536 | unconfirmed events; restart |
| `parsed_arena_bytes` | 32768..131072 | 32768 | waiting input of a connection |
| `channel_key_jobs` | 1..64 | 4 | checks of channel keys at the same time |
| `opaque_jobs` | 1..128 | 8 | checks for logins and new accounts at the same time |
| `query_snapshot_rows` | 512..100000 | 10000 | rows of one long answer |
| `query_snapshots_per_session` | 1..16 | 4 | long answers for one session |
| `query_snapshot_rows_global` | 512..1000000 | 100000 | rows of all long answers |
| `query_snapshot_bytes_global` | 1048576..536870912 | 67108864 | memory of all long answers |

- A client that does not read is disconnected when more lines or more bytes than these wait for it.
- An answer of more than `response_batch_bytes` or 512 lines is a long answer. The relay keeps it
  and sends it in parts. A row is a line; in the answer to `NAMES` every person counts as one. A
  query with more rows, or with more of them than there is room for now, is refused as busy. After a
  `JOIN` the client then does not get the members.
- When a session ends, all of its channels are stored anew in one commit, which has room for 40 MB
  of them. A member takes about 50 bytes, so 15 channels with 50,000 members each still fit. If you
  raise `members_per_channel` so far, lower `channels_per_session`. Otherwise there could be a
  session that cannot end.
- An event is a change that the coordinator tells an edge. If an edge leaves more of them
  unconfirmed than the `base_outbox_` limits allow, the link ends, and the edge gets the whole state
  anew.
- For the clients of one edge there is a fixed limit of 1,000,000 sessions, channels, memberships,
  invitations and accounts together. Beyond it nobody can connect to this edge, and the clients that
  it has cannot join another channel or be invited; the answer is `SERVER_BUSY`.

### `[limits.rate.<name>]`

A table for a rate, such as `[limits.rate.preauth_command]`, needs its three settings
`refill_tokens` (1..1000), `refill_seconds` (1..3600) and `burst` (1..1000). With 1, 1 and 24 a
client can send 24 lines at once, and one more for every second that has passed. A command above its
rate is not carried out, and the client reads `263` or `SERVER_BUSY`. A login above its rate fails,
and a connection is closed. A rate can be anything up to its maximum. A reload changes all rates.

| Rate | Default | Maximum | What it counts |
| --- | --- | --- | --- |
| `new_direct` | 1 per 1 s, burst 8 | 16 per 1 s, burst 64 | connections of an address block |
| `new_onion` | 8 per 1 s, burst 32 | 64 per 1 s, burst 256 | connections through Tor |
| `preauth_command` | 1 per 1 s, burst 24 | 10 per 1 s, burst 50 | lines before registration |
| `registered_command` | 4 per 1 s, burst 20 | 40 per 1 s, burst 200 | commands of a session |
| `guest_message` | 1 per 2 s, burst 4 | 5 per 1 s, burst 20 | messages of a guest |
| `account_message` | 2 per 1 s, burst 10 | 20 per 1 s, burst 100 | messages of an account |
| `channel_message` | 10 per 1 s, burst 40 | 100 per 1 s, burst 400 | messages in a channel |
| `expensive_query` | 1 per 5 s, burst 2 | 2 per 1 s, burst 10 | long queries of a session |
| `channel_key_attempt` | 1 per 30 s, burst 4 | 1 per 1 s, burst 20 | attempts with a channel key |
| `account_creation` | 1 per 720 s, burst 5 | 10 per 3600 s, burst 10 | attempts to make accounts |
| `opaque_attempt` | 1 per 10 s, burst 10 | 1 per 10 s, burst 10 | password logins of a login name |

- An address block is an IPv4 /24 or an IPv6 /56. All connections through Tor count together.
- `account_message` and `channel_message` count messages of encrypted chats too.
- Long queries are `NAMES`, `LIST`, `WHO`, `WHOIS`, `WHOWAS`, `CHATHISTORY` and the one for the
  settings of an account.
- `channel_key_attempt` counts for an account, and for a guest for the session and the address
  block. `account_creation` counts for an invitation, and with `open` for an address block.

### `[privacy]`

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `log_retention_hours` | 1..720 | 24 | reload | hours until a log file is deleted |
| `history_enabled` | `true`, `false` | `false` | restart | whether channels can keep messages |
| `history_default` | `1h`, `24h`, `7d` | `24h` | restart | how long, if the owner does not say |
| `secret_lookup_floor_milliseconds` | 1..50 | 5 | restart | see below |
| `whowas_records` | 1..10000 | 10000 | reload | old nicknames, kept 15 minutes for `WHOWAS` |
| `motd_file` | file | none | reload | the message of the day |
| `public_info_file` | file | none | reload | the answer to `INFO` and `ADMIN` |

- The operator guide describes [message history](operator-guide.md#message-history).
- If a client asks for a channel that does not exist or that it may not know, the answer takes at
  least `secret_lookup_floor_milliseconds`, so that its time does not tell the two apart.

### `[moderation]`

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `audit_signing_private_key_file` | file | required | restart | signs the audit log |
| `audit_trust_manifest_file` | file | required | restart | the public keys for the audit log |
| `audit_retention_days` | 30..365 | 30 | restart | days until an event is deleted |

### `[[moderation.operator]]`

One table for each operator, 1 to 64.

| Setting | Value | Default | Change | What it is |
| --- | --- | --- | --- | --- |
| `operator_id` | ID | required | restart | names the operator in the audit log |
| `signing_key_fingerprint` | hash | required | restart | the key that signs the commands |
| `tls_spki_sha256` | hash | none | restart | the TLS key for `admin_tls` |
| `local_uids` | 0..16 user IDs | empty | restart | the users for `admin_local` |
| `local_gids` | 0..16 group IDs | empty | restart | the groups for `admin_local` |
| `permissions` | see below | required | reload | what the operator may do |
| `enabled` | `true`, `false` | required | reload | `false` ends the sessions too |

The permissions are `observe`, `configure`, `sessions`, `accounts`, `channels`, `federation`,
`backup`, `audit` and `process`. The
[operator guide](operator-guide.md#give-commands-to-a-running-relay) says what each one allows.

## Rules between settings

These rules concern more than one setting. The relay does not start unless they hold, and
`arcd check-config` says what to do.

- On a coordinator `coordinator_server_id` is its own `server_id`, on an edge it is another one.
- At least one client listener is enabled. Only a coordinator with other relays can do without one.
- `dns_name` needs an enabled `client_tls` or `client_wss` listener, `onion_address` an enabled
  `client_onion` listener. `onion_tls_spki_sha256` is the hash of its key. `dns_port` and
  `onion_port` need their address.
- At `dns_name` clients find the enabled `client_tls` listeners, or the `client_wss` listeners if
  there are no others. `dns_tls_spki_sha256` is required if one of these has no
  `tls_certificate_file`. If all of them have a certificate from an authority, there must be no
  `dns_tls_spki_sha256`.
- All `client_tls` and `client_wss` listeners without `tls_certificate_file` have the key with the
  hash in `dns_tls_spki_sha256`, if it is set. Those with a certificate may have another key.
- No two listeners have the same `name`, and no two enabled ones the same `bind`. There is at most
  one `admin_local` and one `admin_tls` listener, disabled ones included.
- `max_connections` of a client listener is at most `limits.client_connections`, that of any other
  at most 64. The operating system allows the relay to open 1,024 files more than its enabled
  listeners accept connections.
- A `client_wss` listener has an entry in `allowed_origins`, or `allow_missing_origin = true`.
- With `federation.enabled = true` a coordinator has exactly one enabled `federation` listener. An
  edge has none, and exactly one `[[federation.peer]]`: its coordinator, with an address in
  `endpoints`. With `federation.enabled = false` no such listener and no peer is enabled.
- `endpoints` has either onion addresses or others, because an edge tries one after the other. With
  both it would connect directly when Tor fails.
- Every peer of a coordinator has `role = "edge"` and no `endpoints`. No two peers have the same ID,
  name or key, and none has the ID or the name of this relay.
- No two operators have the same ID, key, user or group. Their users and groups are also allowed at
  the `admin_local` listener. An enabled `admin_tls` listener needs an operator with
  `tls_spki_sha256`, who may be disabled.
- `state_dir` is below `data_dir`. It does not overlap with `runtime_dir` or `backup_dir`, and these
  two do not overlap with each other. Neither of them is `data_dir`.
- The four phases of a shutdown have at most 120 seconds together.
- `crypto_worker_threads` is at most `channel_key_jobs + opaque_jobs`.
- `tls_handshakes` is at least the number of enabled listeners with TLS, which are all except
  `admin_local`. Each of them keeps a place for its next client, and with fewer places one listener
  could hold back the others.
- `invites_per_channel` and `invites_per_principal` are at most `invites_global`.
- `query_snapshot_rows` is at most `query_snapshot_rows_global` and more than `members_per_channel`.
  Otherwise nobody could list the members of a full channel.
- `response_batch_bytes` is at most a quarter of `client_output_bytes`. Otherwise a few answers in a
  row could cut off a client that reads.
- `query_snapshot_bytes_global` and the largest connection fit into the pool of
  `memory_budget_bytes`.
- `database_max_bytes` is at most `backup_max_bytes`, `conversation_max_bytes` at most
  `total_max_bytes`, and this at most half of `database_max_bytes`.

## What a reload changes

The admin command `REHASH` and the signal SIGHUP let the running relay read its configuration and
all files in it again. It takes over all changes, or none. `REHASH` has one of these answers:

| Answer | Meaning |
| --- | --- |
| `The new configuration is in effect` | all changes count |
| `The configuration has not changed` | there was nothing to do |
| `RESTART_REQUIRED` | something has changed that needs a restart |
| `INVALID_CONFIG` | the file has a mistake, or a new limit is below what is stored |

In front of the word there is a line for each setting that needs a restart, and for each mistake.

- A secret with other bytes or a trust manifest with other keys or times needs a restart too, even
  if the file keeps its name. The only exception is the key that belongs to the certificate of an
  authority.
- Only `database_max_bytes` and `backup_max_bytes` cannot be set below what there is.
- If the system does not let the relay open enough files for the new `max_connections` of all
  listeners, that is a mistake too.
- SIGHUP gives no answer, only [a line in the log](operator-guide.md#change-the-configuration). It
  also works while the disk is [nearly full](operator-guide.md#the-disk-and-the-database). `REHASH`
  is then refused with `STORAGE_UNAVAILABLE`, because the relay cannot record it.
