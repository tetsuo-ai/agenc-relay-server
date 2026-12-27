# Federation protocol

This document is for whoever changes the link between the relays of a network, or writes another
relay that takes part in one. How to make such a network is in the [operator
guide](operator-guide.md#join-relays-to-a-network), and what the relays do inside is in
[Architecture](architecture.md#9-edges).

In the examples `E:` is a line from an edge and `C:` a line from the coordinator. In a grammar `<x>`
is a value. *Base64url* is the encoding of RFC 4648, section 5, without padding; unused bits at the
end must be zero. Keys, signatures and fingerprints have the forms of [section 2.2 of Encrypted
conversations](encrypted-conversations.md#22-signatures-and-sealing-outside-mls). The crate
`agenc-relay-federation-wire` has the lines and the structures in Rust.

## 1. Overview

One relay of a network is the *coordinator*. It keeps the accounts, the channels and the encrypted
conversations, and it decides about every change. Every other relay is an *edge*. An edge has the
connections of its own clients and one link to the coordinator. A network can have 64 edges. They do
not know each other.

Three things cross a link:

- **Requests.** What a client of an edge wants goes to the coordinator, which answers each request
  with one *result*.
- **Events.** The coordinator tells an edge what changes, as far as the clients of this edge may
  know it. From the events the edge keeps a *copy* of sessions, channels and accounts.
- **Calls.** These are what clients ask about [encrypted
  conversations](#11-encrypted-conversations). They are only passed on.

The coordinator stores a change together with its result and its events before it sends anything of
it. The edge stores an event before it confirms it. When a link breaks, both sides send over the
next one what the other has not confirmed, with the same bytes, and both recognize what they already
have. So nothing is carried out twice, and no event is lost. Calls are sent once.

```mermaid
sequenceDiagram
    participant E as Edge
    participant C as Coordinator
    Note over E,C: TLS 1.3, both sides have a pinned key
    E->>C: FHELLO
    C->>E: FHELLO
    E->>C: FREADY
    C->>E: FREADY
    E->>C: FRESUME
    alt the copy of the edge can go on
        C->>E: FRESUME OK, then the missing events
    else the edge needs a new copy
        C->>E: FRESUME SNAPSHOT, FSNAPSHOT BEGIN, ENTRY ..., END
        E->>C: FSNAPSHOT READY
        C->>E: FSNAPSHOT ACTIVE, then the events since BEGIN
    end
    E->>C: FORIGIN RESET, ADD or UPDATE for each client, END
    C->>E: FORIGIN ACK ..., READY
    loop for each command of a client
        E->>C: FREQUEST
        C->>E: FEVENT ..., then FRESULT
        E->>C: FACK
    end
```

| Name | What it is |
| --- | --- |
| server ID | 16 random bytes, the name of a relay for good |
| incarnation, recovery epoch | 16 random bytes each. They name the database of a relay and are both new after a restore |
| session | what a client has from the moment it has entered the chat, with a session ID and a user ID of 16 random bytes each |
| origin | one connection of a client to an edge |
| state generation | a number that the coordinator raises by one with each change |
| revision | the state generation in which a session, a channel or an account has changed last, or in which a member has joined |
| projection generation | the number of the copy that an edge has. Every new copy gets a higher one |
| delivery sequence | the number of an event. It counts from 0 for each copy |
| account session generation | a number that goes up when an account gets a new password. All its sessions end then |

## 2. The connection

Only an edge connects. The table [`[[federation.peer]]`](configuration.md#federationpeer) in its
configuration names up to 8 addresses of the coordinator. They are IP addresses or onion services,
never both, and an onion service is reached through Tor or not at all. The edge tries one address
after the other. Between two attempts it waits a random number of seconds, from 1 up to a limit. The
limit is 2 after the first failure, twice as much after each further one, and never more than 60.
After a link that has lasted 60 seconds the edge begins again with the first address.

The connection is TLS 1.3 with the key exchange X25519MLKEM768 and the ALPN name `agenc-chat-fed/1`,
without resumption or early data. Both sides have a certificate with an ML-DSA-65 key (signature
scheme 0x0905). Each knows the other by the *pin* of this key: the SHA-256 hash of the
SubjectPublicKeyInfo in the certificate. Names, dates and issuers do not count, so a certificate can
be self-signed. The coordinator sees by the pin which edge has connected. If it knows no edge with
this pin, it breaks the handshake off. In TLS 1.3 the edge may learn this only when it reads the
first line.

An edge has one link at a time. The coordinator refuses a second one after the greeting.

A link ends with `close_notify` and the end of the connection. No line says why. Each relay writes
the reason into its own log ([section 12](#12-broken-rules)).

## 3. Lines and objects

### 3.1 Lines

```text
:<sender> <COMMAND> <parameter> ...
@agenc.ag/fed=<part of an object> :<sender> <COMMAND> <parameter> ...
```

- A line ends with CR LF. With them it has at most 8,703 bytes.
- `<sender>` is the `name` that the relay has in its configuration, up to 127 characters.
- One space separates two words. No parameter is empty or begins with a colon.
- The first parameter is the server ID of the relay that receives the line.
- Values of 16 and 32 bytes are written in base64url, with 22 and 43 characters.
- Numbers are decimal, without a sign and without zeros in front.
- `*` stands for a value that does not exist, in `FRESUME` and `FORIGIN ACK` only.

Lines with the command `CONV` have [another form](#11-encrypted-conversations). Any other line ends
the link.

### 3.2 All lines

`<server-incarnation>` is always that of the edge.

| Line | Sent by | Object |
| --- | --- | --- |
| `FHELLO <peer-server-id> <base64url-FederationHello>` | both | |
| `FREADY <peer-server-id> <hello-nonce>` | both | |
| `FPING <peer-server-id> <nonce>` | both | |
| `FPONG <peer-server-id> <nonce>` | both | |
| `FRESUME <coordinator-id> <projection-generation> <last-delivery-sequence-or-star> <last-event-id-or-star>` | edge | |
| `FRESUME OK <edge-id> <projection-generation> <next-delivery-sequence>` | coordinator | |
| `FRESUME SNAPSHOT <edge-id>` | coordinator | |
| `FSNAPSHOT BEGIN <edge-id> <snapshot-token> <recovery-epoch> <projection-generation> <state-generation> <entry-count> <snapshot-digest>` | coordinator | |
| `FSNAPSHOT ENTRY <edge-id> <snapshot-token> <entry-index> <entry-object-id>` | coordinator | `FederationProjectionEntry` |
| `FSNAPSHOT END <edge-id> <snapshot-token>` | coordinator | |
| `FSNAPSHOT READY <coordinator-id> <snapshot-token> <recovery-epoch> <projection-generation> <state-generation> <snapshot-digest>` | edge | |
| `FSNAPSHOT ACTIVE <edge-id> <snapshot-token> <recovery-epoch> <projection-generation> <state-generation> <snapshot-digest>` | coordinator | |
| `FORIGIN RESET <coordinator-id> <server-incarnation>` | edge | |
| `FORIGIN ADD <coordinator-id> <server-incarnation> <origin-id> <generation> <object-id>` | edge | `FederationOrigin` |
| `FORIGIN UPDATE <coordinator-id> <server-incarnation> <origin-id> <generation> <object-id>` | edge | `FederationOrigin` |
| `FORIGIN END <coordinator-id> <server-incarnation>` | edge | |
| `FORIGIN DEL <coordinator-id> <server-incarnation> <origin-id> <generation> <next-operation-sequence>` | edge | |
| `FORIGIN ACK <edge-id> <server-incarnation> <origin-id> <generation> <object-id-or-star>` | coordinator | |
| `FORIGIN READY <edge-id> <server-incarnation>` | coordinator | |
| `FREQUEST <coordinator-id> <server-incarnation> <origin-id> <origin-generation> <operation-sequence> <request-id> <request-object-id>` | edge | `FederationRequest` |
| `FRESULT <home-server-id> <server-incarnation> <origin-id> <origin-generation> <operation-sequence> <request-id> <result-object-id>` | coordinator | `FederationResult` |
| `FEVENT <target-server-id> <delivery-sequence> <event-id> <event-object-id>` | coordinator | `FederationEvent` |
| `FACK <coordinator-id> <delivery-sequence> <event-id>` | edge | |

### 3.3 Objects

A line whose last column above has a structure carries an *object*: the encoding of this structure.
The *object ID* is a hash of it:

```text
object_id = SHA-256("agenc-chat federation object v1" || object)
```

The object is cut into parts of 2,940 bytes, and only the last one can be shorter. Each part goes
into the message tag of a line of its own:

```text
@agenc.ag/fed=v1.<object-id>.<part>.<count>.<total>.<segment>
```

`<part>` counts from 0, and `<count>` is the number of parts. `<total>` is the length of the object
in bytes, and `<segment>` is the part in base64url. The rest of the line is the same in all of them.
The parts come in order. Other lines may stand between them.

This line declares the new connection of a client. Its object has 101 bytes and one part. The line
is broken here to fit the page:

```text
@agenc.ag/fed=v1.bw-lhl_zdZ6w-JJgfsnuOitOe2P5qKovWj-CQa0ofdM.0.1.101.
  AAExGEmZmlykSuXOhr8YadKXjlZwsBF7JHK9pzT8bfhxUZRRtQv2m5OZsAPR11w3d7rqM0NIgKUYrdEB6NkqQJrlfR
  wo6Cd8EUiesd-R4xU7ugAAAAAAAAAAAAAAAAAAAAAAAAA
  :north.example FORIGIN ADD kc1qlSTFZfmriOPIKRLUhA 6jNDSIClGK3RAejZKkCa5Q
  fRwo6Cd8EUiesd-R4xU7ug 0 bw-lhl_zdZ6w-JJgfsnuOitOe2P5qKovWj-CQa0ofdM
```

An object has at most 262,144 bytes. Up to 32 objects of a link can be unfinished at a time, with
8,388,608 bytes together. The next part of an object must come within 15 seconds, and the last one
within 120. Time in which the receiver itself reads nothing does not count. When it has all parts,
it checks the object ID, decodes the structure, and compares its fields with the parameters of the
line. If they do not say the same, the link ends.

### 3.4 Encoding

The structures are in the TLS presentation language (RFC 8446, section 3). For all of them:

- An enumeration takes two bytes.
- `<a..b>` limits the bytes of an `opaque` value, and the number of elements of any other list. The
  length in front counts the same. It takes one, two, three or four bytes, as few as `b` needs.
- A value has only one encoding. The receiver refuses unknown numbers, lengths outside the limits,
  and bytes after the end.
- An ID or a text that does not exist is an empty value.
- A text is UTF-8 without NUL, CR and LF. Only the value of a client tag can have CR and LF. An
  `account_id` is a text, too: `a_` and 22 characters.
- A sorted list has nothing twice.
- `profile_version` is 1, and `network_id` is the ID of the network.

```text
enum { absent(0), present(1), (65535) } Presence;
```

The file [`base-federation-v1.vectors`](../test-data/vectors/base-federation-v1.vectors) has an
example of every structure.

## 4. The greeting

Each side sends `FHELLO` at once, and answers that of the other with `FREADY` and its `hello_nonce`.
The greeting proves that the relay has its signing key, and that both mean the same network and use
the same version of this protocol:

```text
enum { coordinator(1), edge(2), (65535) } FederationRole;

struct {
    uint16 profile_version;
    opaque network_id[32];
    opaque sender_server_id[16];
    opaque expected_peer_server_id[16];
    opaque server_incarnation[16];
    opaque recovery_epoch[16];
    FederationRole role;                      // that of the sender
    opaque hello_nonce[32];                   // random, new for each connection
    opaque profile_hash[32];                  // see section 13
    opaque tls_exporter[32];
} FederationHelloTBS;

struct {
    FederationHelloTBS tbs;
    opaque signing_key[1984];
    opaque signature[3373];
} FederationHello;
```

The signature has the context `agenc-chat federation hello` and covers `tbs`. `tls_exporter` is the
exported value of the connection (RFC 8446, section 7.5) for the label
`EXPORTER-agenc-chat-federation-v1`. The context is the network ID and then both server IDs, the
smaller one first. So a greeting is worth nothing on another connection.

The first line that a relay reads must be the `FHELLO` of the other, and the second its `FREADY`. It
waits 5 seconds for each. The signing key must have the fingerprint in the
[`[[federation.peer]]`](configuration.md#federationpeer) table of the other relay, the signature
must be valid, and every other field must have the value that the relay expects. If not, it closes
the connection.

With `server_incarnation` and `recovery_epoch` each side also learns which database the other has.
[Section 10](#10-lost-links-restarts-and-restores) says what follows from another one.

## 5. Keepalive

A relay that has read nothing for 15 seconds sends `FPING` with 32 random bytes. The other answers
at once with `FPONG` and the same bytes. If this answer is not there within 10 seconds, the link
ends. Time in which the relay itself reads nothing does not count here either. Another `FPONG` than
this one ends the link too.

## 6. The copy of an edge

The coordinator decides what an edge gets: what its clients may know, and nothing else. The edge has
this copy in memory and in its database.

### 6.1 What is in it

| `projection_kind` | Entries | Sorted by |
| --- | --- | --- |
| `session` | the sessions of the clients of this edge | `user_id` |
| `channel_detail` | the channels in which one of these clients is, or to which one is invited | `channel_instance_id` |
| `membership` | the memberships of these clients | `channel_instance_id`, `user_id` |
| `invite` | the invitations for these clients | `channel_instance_id`, `invite_id` |
| `account` | the accounts of these clients | `account_id` |

IDs are sorted by their bytes. Those of an account are the 16 bytes that its text stands for.

The members who are connected to other relays are not in it, nor are the key and the mask lists of a
channel. For every copy these rules hold:

- What an entry names by its ID is in the copy.
- Every session belongs to this edge.
- An account is there only together with one of its sessions, and both have the same account session
  generation.
- A channel is there only together with a membership or an invitation.

```text
enum { session(1), channel_detail(2), membership(3), invite(4), account(5), (65535) }
    FederationProjectionKind;

struct {
    FederationProjectionKind projection_kind;
    opaque value<1..506>;                     // the structure for this kind, see below
} FederationProjectionValue;

struct {
    uint16 profile_version;
    opaque network_id[32];
    opaque target_server_id[16];              // the edge
    uint64 projection_generation;
    FederationProjectionValue projection;
} FederationProjectionEntry;
```

A **session**:

```text
struct { opaque value<1..32>; } FederationNickname;

struct {                                      // the random user and host name that others see
    opaque user_component[10];
    opaque host_component[16];
} FederationPublicCloak;

enum { not_away(0), away(1), (65535) } FederationAwayKind;

struct {
    opaque session_id[16];
    opaque user_id[16];
    opaque home_server_id[16];                // the edge
    uint64 session_revision;
    opaque account_id<0..24>;                 // empty for a guest
    uint64 account_session_generation;        // 0 for a guest
    FederationNickname nickname;
    opaque display_name<0..64>;
    FederationPublicCloak public_cloak;
    opaque account_label<0..32>;              // what the account shows of itself to others
    FederationAwayKind away_kind;
    opaque away_text<0..256>;                 // empty with not_away, and only then
} FederationSessionProjection;
```

A **channel**. The bits of `simple_mode_bits` are `i` 0x01, `m` 0x02, `n` 0x04, `p` 0x08, `s` 0x10
and `t` 0x20 ([modes](client-protocol.md#74-channels-and-modes)). `n` is always set, and
`visibility` says the same as `p` and `s`:

```text
enum { listed(1), unlisted(2), secret(3), (65535) } FederationVisibility;
enum { ephemeral(1), registered(2), (65535) } FederationPersistence;
enum { history_off(0), history_one_hour(1), history_twenty_four_hours(2), history_seven_days(3),
       (65535) } FederationHistoryPolicy;

struct { opaque value<2..64>; } FederationChannelName;

struct {
    opaque channel_instance_id[16];           // a channel that is made again gets a new one
    FederationChannelName canonical_name;     // display_name in small letters
    FederationChannelName display_name;
    uint64 channel_revision;
    FederationVisibility visibility;
    FederationPersistence persistence_policy;
    uint16 simple_mode_bits;
    FederationHistoryPolicy history_policy;
} FederationChannelDetail;
```

A **membership**. Times are in seconds since 1970:

```text
enum { member(0), voice(1), halfop(2), operator(3), admin(4), owner(5), (65535) }
    FederationRoleLevel;

struct {
    opaque channel_instance_id[16];
    opaque user_id[16];
    FederationRoleLevel role;
    uint64 membership_revision;
    uint64 joined_at;
} FederationMembership;
```

An **invitation**, for an account or for a guest:

```text
enum { account_principal(1), guest_principal(2), (65535) } PrincipalKind;

struct {
    PrincipalKind kind;
    opaque identifier<16..24>;                // the account ID, or the user ID of a guest
} PrincipalRef;

struct {
    opaque channel_instance_id[16];
    opaque invite_id[16];
    PrincipalRef target_principal;
    opaque inviter_user_id[16];
    uint64 creation_revision;
    uint64 expires_at;
} FederationInviteProjection;
```

An **account**:

```text
struct {
    opaque account_id[24];
    uint64 account_session_generation;
    uint64 account_revision;
} FederationAccountProjection;
```

### 6.2 Going on with a copy

After the greeting the edge asks with `FRESUME` how to go on, once on each link. It names the
projection generation of its copy and the last event that it has stored. If the copy has had no
event yet, both parameters of the event are `*`.

The coordinator keeps the events that the edge has not confirmed. If the event is the last confirmed
one or a later one of this copy, it answers `FRESUME OK` with the number of the next event, and
sends the events from there on. Otherwise the edge gets a new copy.

An edge knows itself that its copy is of no use if it has none, if the coordinator has another
database than the one from which the copy comes, if it has begun to store a later copy, or if an
event did not fit. It then names the event 18446744073709551615 with an ID of zeros, and the highest
projection generation from which it may have stored something, or 0.

### 6.3 A new copy

1. The coordinator takes all entries at one moment. The copy gets a projection generation that is
   higher than its last one for this edge and than the one in `FRESUME`, and a token of 32 random
   bytes. From this moment on each change is an event of the new generation. The coordinator keeps
   these events for step 4. It stores the generation before it sends anything of the copy, so that
   no other copy ever gets the same one, not even after a crash.
2. It sends `FRESUME SNAPSHOT`, `FSNAPSHOT BEGIN`, one `FSNAPSHOT ENTRY` for each entry and
   `FSNAPSHOT END`. The entries are sorted by `projection_kind` and then as the table above says.
   `<entry-index>` counts from 0.
3. The edge checks the digest, the order and the rules of section 6.1. It closes the connections of
   its clients, because their sessions may be gone, except those that the coordinator has never
   heard of. When it has stored the copy, it sends `FSNAPSHOT READY`.
4. The coordinator stores this and answers `FSNAPSHOT ACTIVE`. Then it sends the events.
5. The edge puts the new copy in the place of the old one.

`FSNAPSHOT READY` and `FSNAPSHOT ACTIVE` repeat the values of `FSNAPSHOT BEGIN`. The digest is

```text
snapshot_digest = SHA-256("agenc-chat federation snapshot v1" || recovery_epoch
    || uint64 projection_generation || uint64 state_generation
    || uint24 entry_count || the object IDs of all entries)
```

A copy has at most 1,000,000 entries with 536,870,912 bytes. The coordinator refuses commands that
would give an edge more entries. `FSNAPSHOT READY` must come within 15 minutes, or the link ends.

If the link breaks when the edge has stored all of the copy, it sends `FSNAPSHOT READY` again over
the next one, in the place of `FRESUME`, unless the coordinator has another database by then. The
coordinator answers with the same `FSNAPSHOT ACTIVE`. If it cannot use the copy any more, it begins
again with step 1.

## 7. The connections of clients

The coordinator has to know for which client of an edge a request is. So the edge declares each
connection of a client. For the coordinator this is an *origin*:

```text
struct {
    uint16 profile_version;
    opaque network_id[32];
    opaque home_server_id[16];                // the edge
    opaque server_incarnation[16];            // that of the edge
    opaque origin_id[16];                     // random, new for each connection
    uint64 generation;                        // 0 without a session, 1 with one
    opaque session_id<0..16>;                 // empty without a session
    opaque user_id<0..16>;                    // empty without a session
    opaque account_id<0..24>;                 // empty without a session, and for a guest
    uint64 account_session_generation;        // 0 without a session, and for a guest
} FederationOrigin;
```

After `FRESUME OK` or `FSNAPSHOT ACTIVE` the edge declares all connections that it has, once on each
link:

1. It sends `FORIGIN RESET`.
2. It sends `FORIGIN ADD` for each connection without a session, with generation 0, and
   `FORIGIN UPDATE` for each connection with a session, with generation 1. The coordinator stores
   each declaration and answers `FORIGIN ACK` with its object ID.
3. It sends `FORIGIN END`. The coordinator ends all origins of the edge that were not declared
   again, together with their sessions. Then it sends `FORIGIN READY`.

While the link is up, the edge declares each new connection with `FORIGIN ADD`. When the client has
its session, the edge declares the connection a second time, with `FORIGIN UPDATE`. For that it
waits until the first declaration is confirmed. When the connection has ended, the edge sends
`FORIGIN DEL` with the generation and the number that the next request would have had. The
coordinator answers `FORIGIN ACK` with `*` in the place of the object ID, and ends the session if
there is one.

A declaration that the coordinator has already is confirmed again. One that names another user or
another account than the session has ends the link. A session that an edge declares may have ended
at the coordinator a moment before. Such a declaration is not confirmed. The origin ends, and the
edge hears of the end of the session by an event. If its client has gone as well, the edge deletes
the connection when `FORIGIN READY` comes.

## 8. Requests and results

### 8.1 Requests

```text
enum { session_open(1), session_close(2), command(3), login(4), (65535) } FederationOpcode;

struct {
    uint16 profile_version;
    opaque network_id[32];
    opaque home_server_id[16];                // the edge
    opaque server_incarnation[16];            // that of the edge
    opaque origin_id[16];
    uint64 origin_generation;
    uint64 operation_sequence;
    uint64 first_unanswered;
    opaque request_id[16];                    // random
    FederationOpcode opcode;
    opaque operation<1..262144>;              // the structure for this opcode, see section 8.2
} FederationRequest;
```

The requests of an origin are numbered from 0 in each generation, without gaps. The edge sends one
when `FORIGIN READY` has come and the declaration with this generation is confirmed. It keeps the
request until it has the result. If the link breaks before that, the edge sends the same bytes over
the next one.

What the coordinator does depends on the number:

- **The next one.** It carries the request out, and stores the result together with the change.
- **One that has a result.** If the object is the same as then, it sends the stored result again.
- **One whose result it has deleted.** It answers `failed` with the code `ORIGIN_EXPIRED` and ends
  the origin.

Everything else ends the link: a gap, another request with a used number, or the `request_id` of
another request whose result it still has. `first_unanswered` is the lowest number of this
generation whose result the edge still needs. The coordinator deletes the results before it. What is
left when a connection has ended goes a day later.

The coordinator carries out one request of an edge at a time, in the order in which they come. If
one has to wait, for example until a password is checked, the later ones of this edge wait as well.

### 8.2 Operations

| Operation | When | Results |
| --- | --- | --- |
| `login` | before the client has a session | `failed`, `login_answered` |
| `session_open` | once, before the client has a session | `failed`, `session_registered` |
| `command` | with a session | `failed`, `answered`, `reply_page`, `history_page`, `history_expired` |
| `session_close` | with a session | `failed`, `answered` |

**`login`** passes on one message of a [login](client-protocol.md#6-logins). The coordinator
remembers an accepted login until the origin ends or it is started again itself. The login does not
count any more when the account has a new password, is suspended or deleted, or has lost the device.

```text
enum { password(1), device(2), create(3), (65535) } LoginMechanism;

struct {
    LoginMechanism mechanism;
    Presence first;                           // present with the first message of a login
    opaque message<0..16384>;
    opaque channel_binding<0..32>;            // 32 bytes for a device, otherwise empty
} Login;
```

`channel_binding` is the value from the TLS connection of the client that [the device
signs](encrypted-conversations.md#4-device-login).

**`session_open`** lets the client enter the chat, with the account of its login or as a guest:

```text
struct {
    Presence logged_in;                       // whether the login of this origin counts
    opaque nickname<1..32>;
    opaque realname<0..64>;                   // the first display name
} SessionOpen;
```

**`command`** is a line of the client. The coordinator carries it out like one of its own clients:

```text
struct {
    opaque session_id[16];
    opaque line<1..8701>;                     // with its tags, without CR LF
    opaque capabilities<0..512>;              // of the client, with one space between two names
    Presence charged;                         // absent if the line only asks for the next page
    uint16 channel_keys;                      // how many keys of a JOIN may be tried
    opaque cursor<0..32>;                     // empty, or 32 bytes for the next page
} Command;
```

An edge does not tell the address of a client. So it counts itself what is [limited for an
address](architecture.md#102-buckets). `channel_keys` says how many channel keys the address of a
guest may still try. For a client with an account it is the number of keys in the line, because the
coordinator counts those of an account.

**`session_close`** ends the session of a client that has gone:

```text
struct {
    opaque session_id[16];
    opaque reason<0..256>;                    // the last words of the client
} SessionClose;
```

### 8.3 Results

```text
enum { failed(1), answered(2), session_registered(3), login_answered(4), reply_page(5),
       history_page(6), history_expired(7), (65535) } FederationResultKind;

struct {
    uint16 profile_version;
    opaque network_id[32];
    opaque home_server_id[16];                // the first seven fields are those of the request
    opaque server_incarnation[16];
    opaque origin_id[16];
    uint64 origin_generation;
    uint64 operation_sequence;
    opaque request_id[16];
    opaque request_object_id[32];
    FederationResultKind result_kind;
    opaque result<0..262144>;                 // the structure for this kind, see below
    FederationReply replies<0..512>;          // see section 8.4
} FederationResult;
```

A result has its place among the events. It comes after all events that the coordinator had for this
edge when the result was stored, and before all later ones. So all events of a change come before
the result of the request that has caused it. The edge takes events and results in the order in
which they come: it tells its client the answer when it has stored all events before it. While a
result waits for its place, the coordinator carries out no further request of this edge.

**`answered`**: the coordinator has carried out the command or refused it. The replies are all lines
that the client gets. There can be none. Of the other kinds only `reply_page` has replies.

```text
struct {} Answered;
```

**`failed`**: the request was not carried out, and the code says why.

```text
struct { opaque reply_code<1..64>; } Failed;
```

| Code | Meaning |
| --- | --- |
| `BAD_STATE` | the nickname of a `session_open` is in use |
| `NOT_ALLOWED` | the session has ended, the login does not count any more, or the account has too many sessions |
| `ORIGIN_EXPIRED` | the result was deleted already |
| `QUERY_EXPIRED` | the question for the next page came too late |
| `SERVER_BUSY` | the coordinator cannot do it now, for example because it has no room |
| `UNAVAILABLE` | the coordinator made a fault with this request. The edge closes the connection of the client |

**`session_registered`** has the new session:

```text
struct {
    opaque session_id[16];
    opaque user_id[16];
    opaque account_id<0..24>;                 // empty for a guest
    uint64 account_session_generation;        // 0 for a guest
} SessionRegistered;
```

**`login_answered`** has the message for the client, also when the login is refused:

```text
enum { continue(1), accepted(2), refused(3), (65535) } LoginOutcome;

struct {
    LoginOutcome outcome;
    opaque answer<0..8192>;                   // can be empty
} LoginAnswered;
```

The other three kinds are in the next two sections.

### 8.4 Replies and pages

A reply is one line for the client, without message tags. The edge adds those, for example the label
of the command. If `source` is empty, the edge writes its own name in front of the line. So a client
gets the same answer everywhere.

```text
struct { opaque value<1..2048>; } FederationParameter;   // no space, and no colon in front

struct {
    opaque source<0..127>;                    // no space
    opaque command<1..32>;                    // a number or word of the client protocol
    FederationParameter parameters<0..15>;
    Presence trailing_presence;               // whether a last parameter follows after a colon
    opaque trailing<0..8701>;
} FederationReply;
```

If an answer does not fit into one `answered`, the coordinator gives it in pages of at most 65,536
bytes, each as a result of the kind **`reply_page`**:

```text
struct {
    opaque snapshot_token[32];                // the same for all pages of an answer
    uint32 page_sequence;                     // counts from 0
    opaque next_cursor<0..32>;                // empty on the last page
} ReplyPage;
```

The edge gets the next page with a `command` that has the same line, and `next_cursor` as `cursor`.
A cursor can be used once and for 60 seconds, and all pages must be read within 600. All of them
show the state at the moment of the first. If the client asks something else in between, the rest is
gone.

### 8.5 History

The answer to a [`CHATHISTORY`](client-protocol.md#11-history) comes in results of the kind
**`history_page`**. They have the messages themselves, because the coordinator does not store the
text of messages with a result:

```text
enum { privmsg(1), notice(2), tagmsg(3), (65535) } FederationMessageKind;

struct {
    opaque key<1..255>;                       // begins with "+"
    opaque value<0..256>;
} FederationClientTag;

struct {
    opaque message_id[16];
    uint64 channel_event_sequence;            // the place in the history
    uint64 received_unix_milliseconds;
    uint64 expires_unix_milliseconds;         // whole seconds after that
    FederationMessageKind message_kind;       // never tagmsg
    FederationSourceView sender;              // see section 9.2
    FederationClientTag tags<0..16>;          // sorted by key
    opaque body<0..512>;
} FederationHistoryMessage;

struct {                                      // on what the right to read rests
    opaque session_id[16];
    opaque user_id[16];
    opaque account_id<0..24>;
    uint64 account_session_generation;
    uint64 membership_revision;
    uint64 history_authorization_generation;
} FederationHistoryAuthorization;

struct {
    opaque channel_instance_id[16];
    FederationChannelName channel_name;
    FederationHistoryAuthorization authorization;
    opaque snapshot_token[32];                // the same for all pages of an answer
    uint64 snapshot_state_generation;         // later messages are not in the answer
    uint32 page_sequence;                     // counts from 0
    opaque next_cursor<0..32>;                // empty on the last page
    FederationHistoryMessage messages<0..7>;
} HistoryPage;
```

The messages are sorted by `channel_event_sequence`. The edge makes the lines for the client from
them. If the client has left the channel since, or if the channel has no history any more, the edge
ends the answer there. Cursors work as in section 8.4.

The `tags` of a message are its [client-only tags](client-protocol.md#42-tags). Their keys and
values have at most 1,024 bytes together.

If the coordinator gets such a request a second time, it reads the messages again. When it cannot
make the same page any more, for example because a message has expired, the result is
**`history_expired`**, and the answer ends:

```text
struct { opaque original_result_object_id[32]; } HistoryExpired;
```

## 9. Events

### 9.1 Delivery

```text
enum { session_visible(1), session_hidden(2), nickname_changed(3), channel_visible(4),
       channel_hidden(5), member_joined(6), member_parted(7), channel_modes_changed(8),
       topic_changed(9), invited(10), kicked(11), away_changed(12), display_name_changed(13),
       message_delivered(14), channel_destroyed(15), account_label_changed(16),
       channel_policy_changed(17), account_state_changed(18), invite_removed(19),
       presence_changed(20), (65535) } FederationEventKind;

struct {
    uint16 profile_version;
    opaque network_id[32];
    opaque target_server_id[16];              // the edge
    uint64 projection_generation;
    uint64 coordinator_state_generation;      // that of the change
    uint64 delivery_sequence;
    opaque event_id[16];                      // random
    FederationEventKind event_kind;
    opaque event<1..262144>;                  // the structure for this kind, see section 9.3
} FederationEvent;
```

The events of a projection generation are numbered from 0 without gaps. The edge stores an event
together with what it changes in the copy. Then it confirms the event with `FACK` and shows it to
its clients. A `FACK` also confirms all events before this one.

Before that the edge checks the event: its number, that the copy has everything that the event
names, and that no revision goes down. If something does not fit, the link ends.

The coordinator keeps an event until it is confirmed. The settings [`base_outbox_objects_per_edge`
and `base_outbox_bytes_per_edge`](configuration.md#limits) say how much it keeps for an edge. If
there is more, it deletes the events and ends the link, and the edge gets a new copy.

### 9.2 People in events

```text
struct {
    opaque user_id[16];
    FederationNickname nickname;
    FederationPublicCloak public_cloak;
    opaque account_label<0..32>;              // empty without a label
} FederationSourceView;                       // what others see of a person

struct {
    Presence user_present;                    // absent if the relay itself has made the change
    opaque source<0..108>;                    // a FederationSourceView, or empty
} FederationActorView;

struct { opaque value[16]; } FederationChannelId;

struct {
    FederationSourceView source;
    opaque home_session_projection<0..506>;   // a FederationSessionProjection, or empty
    FederationChannelId channels<0..256>;     // sorted
} FederationSessionEventView;

struct {
    FederationMembership membership;
    FederationSourceView source;              // the member
} FederationMembershipView;
```

`home_session_projection` has the whole session as it is after the change, with the same values as
`source`. Only the edge to which the person is connected gets it, the *home edge*. `channels` are
the channels of the person in which the edge has members. Its members there see the change.

### 9.3 All events

`edges with members` are the edges that have at least one client in the channel.

| Event | Goes to | What it says |
| --- | --- | --- |
| `session_visible` | home edge | a client has entered the chat |
| `session_hidden` | home edge, edges with members in a channel of the person | a session has ended |
| `nickname_changed`, `display_name_changed`, `away_changed`, `account_label_changed` | the same | something about a person has changed |
| `account_state_changed` | edges with a session of the account | the entry of the account has changed |
| `channel_visible` | an edge that gets its first member or invitation of a channel | the entry of the channel. The event with the member or the invitation follows |
| `channel_hidden` | an edge that has lost the last one | the channel leaves the copy |
| `channel_policy_changed` | edges that have the channel | the entry of the channel has changed |
| `channel_destroyed` | edges that have the channel | the channel is gone, with its members and invitations |
| `member_joined`, `member_parted`, `kicked` | edges with members before or after, home edge | somebody has come or gone |
| `topic_changed`, `channel_modes_changed` | edges with members | the channel has a new topic or other modes |
| `message_delivered` | the home edges of those who get the message, and for a message to a person that of the sender | a message |
| `invited` | the home edges of the invited person, edges with members | an invitation |
| `invite_removed` | edges that have the invitation | an invitation is used up, replaced or has expired, or the person has no session at this edge any more |
| `presence_changed` | edges with clients that watch a nickname with `MONITOR` | nicknames that are in use now, or no longer |

`resulting_revision` is the new revision of the channel: the state generation of the change. An edge
gets at least one event for every change of a channel that it has, if need be a
`channel_policy_changed`.

**Sessions and accounts**:

```text
struct { FederationSessionEventView session; } SessionVisible;

enum { client_quit(1), transport_lost(2), origin_expired(3), account_deleted(4),
       operator_removed(5), security_fenced(6), session_replaced(7), (65535) }
    FederationSessionHideKind;

struct {
    opaque channel_instance_id[16];
    uint64 resulting_revision;
} FederationDepartedChannel;

struct {
    FederationSourceView source;
    uint64 last_revision;                     // that of the session before it ended
    FederationSessionHideKind hide_kind;
    FederationDepartedChannel channels<0..256>;   // as in FederationSessionEventView
    opaque reason<0..256>;                    // what others read
} SessionHidden;

struct {
    FederationNickname old_nickname;
    FederationSessionEventView session;       // with the new one
} NicknameChanged;

struct {
    FederationSessionEventView session;
    opaque display_name<0..64>;
} DisplayNameChanged;

struct {
    FederationSessionEventView session;
    FederationAwayKind away_kind;
    opaque away_text<0..256>;
} AwayChanged;

struct { FederationSessionEventView session; } AccountLabelChanged;

struct { FederationAccountProjection account; } AccountStateChanged;
```

| `hide_kind` | What has ended the session | `reason` |
| --- | --- | --- |
| `client_quit` | its client has sent `QUIT`, or its connection has ended | what the client has said, nothing, or why the connection has ended |
| `transport_lost` | a client of the coordinator had it, and it was still open when the coordinator started again | `connection closed` |
| `origin_expired` | its edge was away for too long | `connection closed` |
| `account_deleted` | its account was deleted | `account deleted` |
| `operator_removed` | an operator has removed it | `connection closed` |
| `security_fenced` | the account has a new password or root key, or no longer this device | `connection closed` |
| `session_replaced` | the device has a new session | `connection closed` |

**Channels**. The `actor` of a `topic_changed` is always a person. `set_at` is in seconds since
1970, `message_id` has 16 bytes, and `topic` is not empty. If the topic was removed, all three are
empty or 0:

```text
struct { FederationChannelDetail channel; } ChannelVisible;

struct {
    opaque channel_instance_id[16];
    uint64 last_revision;                     // that of the change; the channel keeps its own
} ChannelHidden;

struct { FederationChannelDetail channel; } ChannelPolicyChanged;

struct {
    opaque channel_instance_id[16];
    uint64 final_revision;                    // that of the change
} ChannelDestroyed;

struct {
    opaque channel_instance_id[16];
    uint64 resulting_revision;
    FederationActorView actor;
    Presence topic_presence;
    opaque topic<0..1024>;
    uint64 set_at;
    opaque message_id<0..16>;
} TopicChanged;
```

**Members**. The revision of the person's session is 0 for every edge but the home edge:

```text
struct {
    FederationMembershipView membership;
    uint64 resulting_home_session_revision;
    opaque display_name<0..64>;
} MemberJoined;

struct {
    opaque channel_instance_id[16];
    FederationSourceView source;
    uint64 resulting_revision;
    uint64 resulting_home_session_revision;
    Presence reason_presence;
    opaque reason<0..256>;
} MemberParted;

struct {
    opaque channel_instance_id[16];
    FederationActorView actor;
    FederationSourceView target;
    uint64 resulting_revision;
    uint64 target_home_session_revision;
    Presence reason_presence;
    opaque reason<0..256>;
} Kicked;
```

**Modes**. A command with more than six changes makes several events with the same revision:

```text
enum { add(1), remove(2), (65535) } ModeDirection;
enum { ban(1), ban_exception(2), invite_exception(3), key(4), member_limit(5), invite_only(6),
       moderated(7), private(8), secret(9), topic_protected(10), owner(11), admin(12),
       operator(13), halfop(14), voice(15), (65535) } ChannelMode;

struct {
    ModeDirection direction;
    ChannelMode mode;
    opaque argument<0..158>;
} FederationProjectedModeChange;

struct {
    opaque channel_instance_id[16];
    uint64 resulting_revision;
    FederationActorView actor;
    FederationProjectedModeChange changes<1..6>;
} ChannelModesChanged;

enum { account_mask(1), user_mask(2), nickname_glob(3), cloak_glob(4), (65535) }
    FederationMaskKind;

struct {
    FederationMaskKind kind;
    Presence quiet;                           // present for a ban that only silences
    opaque value<1..96>;                      // the account ID, the user ID or the pattern
} FederationTypedMask;
```

| `mode` | `argument` |
| --- | --- |
| `ban` to `invite_exception` | the [mask](client-protocol.md#72-masks) as a `FederationTypedMask` |
| `key` | `Presence`: whether the channel has a key now. The key itself is not sent |
| `member_limit` | `uint32`: the limit now, or 0 for none |
| `invite_only` to `topic_protected` | empty |
| `owner` to `voice` | the member with the new role as a `FederationMembershipView` |

**Messages**:

```text
enum { channel_target(1), user_target(2), (65535) } TargetKind;

struct {
    opaque message_id[16];
    FederationMessageKind message_kind;
    TargetKind target_kind;
    opaque target_id[16];                     // a channel or a user
    opaque target_nickname<0..32>;            // empty for a channel
    FederationSourceView sender;
    uint64 target_revision;                   // that of the channel, or of the user's session
    uint64 received_unix_milliseconds;
    FederationClientTag tags<0..16>;          // sorted by key
    opaque body<0..512>;                      // empty for tagmsg
} FederationDeliveredMessage;

struct { FederationDeliveredMessage message; } MessageDelivered;
```

**Invitations**. A person has at most one invitation into a channel. A new one replaces it, and the
old one counts as `expired`. Once a minute the coordinator removes the invitations whose 10 minutes
are over. Only the home edges of the invited person get `local_invite_projection`. When an account
gets its first session at an edge, its earlier invitations come as events, too. Their
`creation_revision` is lower than `coordinator_state_generation`, and their `resulting_revision` is
the one that the channel has already. The edge does not tell the members of the channel again:

```text
struct {
    opaque channel_instance_id[16];
    opaque invite_id[16];
    uint64 resulting_revision;
    opaque local_invite_projection<0..91>;    // a FederationInviteProjection, or empty
    FederationActorView inviter;
    FederationSourceView named_target;
} FederationInviteEventView;

struct { FederationInviteEventView invite; } Invited;

enum { consumed(1), expired(2), projection_hidden(3), (65535) } FederationInviteRemovalKind;

struct {
    opaque channel_instance_id[16];
    opaque invite_id[16];
    uint64 resulting_revision;                // the channel keeps its own with projection_hidden
    FederationInviteRemovalKind removal_kind;
} InviteRemoved;
```

**Watched nicknames**. The coordinator keeps the lists that clients make with
[`MONITOR`](client-protocol.md#8-commands):

```text
struct {
    opaque watcher_user_ids<16..16384>;       // the user IDs of the clients, sorted
    FederationNickname offline<0..100>;
    FederationNickname online<0..100>;
} PresenceChanged;
```

### 9.4 The order of events

All events of one change have the same `coordinator_state_generation`. A change can have several
parts, for example a `JOIN` of three channels. They come one after the other, as the client has
named them. The events of each part have this order:

1. `session_visible` and `channel_visible`,
2. the change itself,
3. `session_hidden` and `invite_removed`,
4. `channel_hidden` and `channel_destroyed`.

`presence_changed` comes last of all. So an event never names a session or a channel that the edge
does not have.

### 9.5 What an edge shows

An edge makes the lines for its clients from the events, as the coordinator does for its own. The
client that has given the command gets all lines from the result, so the edge does not show it the
events of its own command. The one exception is a message with the capability `echo-message`: its
text is only in the event.

If the link is lost before the result comes, the client gets the lines of the events that the edge
has read, and then the error. The edge does not wait for this result any more. If other events of
the command come over the next link, it shows them to the client like those of others.

## 10. Lost links, restarts and restores

**The link is lost.** The edge answers the commands that wait, and all new ones, with [an error
about the network](client-protocol.md#103-the-relays-of-a-network). It closes the connection of a
client that waits for its session, because that may exist already. All other clients stay connected.
The coordinator keeps the sessions of the edge for 120 seconds. If the edge is back by then, it goes
on with its copy.

**The edge comes back later.** The coordinator has ended its sessions, and the edge gets a new copy.
While sessions are still being ended, the coordinator closes each link of this edge after the
greeting.

**A relay was started again.** An edge has its copy, but no connections any more, so it declares
none, and the coordinator ends the sessions. If the coordinator was started again, the 120 seconds
begin anew.

**A database was restored.** Then the relay has a new incarnation and a new recovery epoch. For an
edge, the coordinator ends everything of the old incarnation before it lets the edge in. For the
coordinator, all edges get a new copy.

**An operator locks an edge out** [with
`PEER QUARANTINE`](operator-guide.md#end-a-link-or-take-an-edge-out). The coordinator ends the link
and the sessions, and closes each new link of this edge after the greeting, until the operator lets
it in again. Then the edge gets a new copy.

## 11. Encrypted conversations

What clients ask about encrypted conversations goes over the same link, in lines with the command
`CONV`. [Section 12 of Encrypted conversations](encrypted-conversations.md#12-several-servers)
describes them. The edge sends the first one after `FORIGIN READY`. Notices of the coordinator can
come at any time after the greeting. These lines take turns with the others, so that a large object
does not hold up the chat.

## 12. Broken rules

A relay that reads something that this document does not allow ends the link. One of these words is
then in its log. The [operator guide](operator-guide.md#links-to-other-relays) explains the other
reasons for the end of a link.

| Word | What was wrong |
| --- | --- |
| `unreadable_line` | the form of a line, or its sender |
| `broken_object` | the parts of an object: their order, their number, their time or their hash |
| `unreadable_object` | the encoding of an object, or a value in it |
| `misaddressed` | a line that is for another relay, or whose parameters and object do not say the same |
| `unexpected_frame` | a second greeting, or a `FPONG` that nobody has asked for |
| `out_of_turn` | the time of a line, for example an event before `FRESUME OK` |
| `wrong_origin` | an origin, a session or a number that the relay does not know in this place |
| `wrong_acknowledgement` | a `FACK` for an event that was not sent |
| `contradiction` | an event, a copy, a result or a `FRESUME OK` that does not fit what the edge has |

After an event that it cannot read or that does not fit, the edge asks for a new copy over the next
link. The coordinator would only repeat the event. It also repeats the result of a request that the
edge sends again. The edge has answered the client by then, so it does not look at this result.

## 13. The registry

The file [`federation.registry`](../protocol/federation.registry) has all lines, structures,
enumerations and limits of this document in a form for programs. Its limits are:

| Name | Value | What it limits |
| --- | --- | --- |
| `profile_version` | 1 | |
| `client_physical_line_bytes` | 8,703 | a line with CR LF |
| `server_prefix_name_bytes` | 127 | the name of a relay |
| `fhello_bytes` | 5,553 | the length of a `FederationHello` |
| `fhello_timeout_seconds` | 5 | the time for `FHELLO`, and then for `FREADY` |
| `federation_keepalive_idle_seconds` | 15 | the time without a line until `FPING` |
| `federation_keepalive_timeout_seconds` | 10 | the time until `FPONG` |
| `base_object_bytes` | 262,144 | an object |
| `base_fragment_bytes` | 2,940 | a part of an object |
| `base_fragment_count` | 90 | the parts of an object |
| `base_fragment_idle_seconds` | 15 | the time between two parts |
| `base_fragment_total_seconds` | 120 | the time for all parts |
| `base_incomplete_objects_per_link` | 32 | the unfinished objects of a link |
| `base_reassembly_bytes_per_link` | 8,388,608 | their bytes |
| `snapshot_entries` | 1,000,000 | the entries of a copy |
| `query_cursor_seconds` | 60 | the time until the question for the next page |
| `query_snapshot_absolute_seconds` | 600 | the time for all pages |
| `origin_disconnect_grace_seconds` | 120 | how long the sessions of an edge without a link are kept |

`scripts/generate-registry.py` makes the code for the crates from the file. A hash of it goes into
every greeting:

```text
profile_hash = SHA-256("agenc-chat base federation profile registry v1" || 0x00 || file)
```

`arcd version` prints it in base64url as the base profile. Two relays make a link only if they have
the same hash. Whoever changes a rule that is not in the file must raise `profile_version`, so that
relays with different rules do not meet.
