# Administration protocol

This document is for whoever writes a tool that administers an AgenC Relay. The program `arcd admin`
is one. What the commands do, and when to use them, is in the [operator
guide](operator-guide.md#give-commands-to-a-running-relay).

In the examples `C:` is a line from the tool and `S:` a line from the relay. In a grammar `<x>` is a
value. *Base64url* is the encoding of RFC 4648, section 5, without padding; unused bits at the end
must be zero. Byte formats use the notation of [section 2.4 of Encrypted
conversations](encrypted-conversations.md#24-encoding). Keys, signatures and fingerprints have the
forms of [its section 2.2](encrypted-conversations.md#22-signatures-and-sealing-outside-mls). The
crate `agenc-relay-admin` has both sides of the protocol in Rust.

## 1. Overview

Operators have connections of their own, apart from the chat. Both sides send lines of text. The
relay begins with a challenge, and the operator signs it to log in. Then the operator gives one
command after the other, each with its own signature, and the relay answers each before it reads the
next. For some commands it asks back first. This session stops a relay:

```text
S: NOTE OPER CHALLENGE Z2dXCYnV-UjQPGrKL31HaT2mUT7UT49nPPj4YjUeBSw :Sign this to log in
C: OPER <public key> <signature>
S: NOTE OPER OK :You are logged in
C: @+agenc.ag/admin=0.<signature> INFO
S: NOTE INFO VALUE ready 1
S: NOTE INFO VALUE live 1
S: NOTE INFO OK :INFO
C: @+agenc.ag/admin=1.<signature> DIE :new disk
S: NOTE DIE CONFIRM v9pIsXjDLaEl4Fs1yT9jjQ :Repeat the command with this token
C: @+agenc.ag/admin=2.<signature>;+agenc.ag/confirm=v9pIsXjDLaEl4Fs1yT9jjQ DIE :new disk
S: NOTE DIE OK :The relay stops
S: ERROR :The relay stops
```

A signature covers the relay, the session and the number of the command. So a signed command is
worth nothing at another relay or a second time, and the [audit log](#6-the-audit-log) proves who
gave it.

A tool needs the signing key of the operator, the network ID and the server ID of the relay, and one
of the two ways to connect. `arcd identity` prints both IDs. The relay knows the operator from a
[`[[moderation.operator]]`](configuration.md#moderationoperator) table, which has the fingerprint of
the key.

## 2. Connection

**Unix socket.** The listener with the purpose `admin_local` names the path, usually
`/run/arcd/admin.sock`. The relay asks the system for the user and the group of the process that
connects. If [the listener](configuration.md#listenersendpoint) admits neither of them, the relay
closes the connection without a line.

**TLS.** A listener with the purpose `admin_tls` takes TLS 1.3 with the key exchange X25519MLKEM768
and the ALPN name `agenc-chat-admin/1`. Both sides have a certificate. Each knows the other by the
*pin* of its key: the SHA-256 hash of the SubjectPublicKeyInfo in the certificate. Names, dates and
issuers do not count, so a certificate can be self-signed. The key of the relay is an ML-DSA-65 key
(signature scheme 0x0905), which not every TLS library can verify. If the listener has a
`tls_certificate_file`, the relay shows this certificate instead. The key of the operator can be an
ECDSA, Ed25519, RSA or ML-DSA key. `arcd identity` prints the pin of the relay. The pin of the
operator is `tls_spki_sha256` in the table of the operator. If no enabled operator has the pin, the
relay breaks the handshake off. In TLS 1.3 the tool may learn this only when it reads the first
line.

From here on both ways are the same:

- A line is UTF-8 without control characters and ends with CR LF. One space separates two words.
- Keys, signatures, IDs and tokens are written in base64url. A network ID and a session ID have 43
  characters, every other ID 22.
- Numbers are decimal, without a sign and without zeros in front.
- With CR LF a login has at most 7,152 bytes, a command 5,172, of these 592 for `<command>`, and a
  line from the relay 10,139.
- The relay carries out one command at a time for all operators together. While it writes a backup,
  for example, every other command and every login has to wait.
- The relay waits 30 seconds for the login and 15 minutes for each command. It also closes the
  connection if the tool does not read an answer for 30 seconds.

## 3. Login

The relay sends the session ID, 32 random bytes that are new for each connection. The tool answers
with the whole public key, because the relay has only its fingerprint:

```text
NOTE OPER CHALLENGE <session ID> :Sign this to log in
OPER <public key> <signature>
```

The signature has the context `agenc-chat admin session` and covers `Login`:

```text
struct { opaque network_id[32]; opaque server_id[16]; } Relay;
enum { unix_socket(1), tls(2), (255) } Way;
struct { Relay relay; opaque session_id[32]; Way way; opaque exporter[32]; } Login;
```

On the Unix socket `exporter` is 32 zero bytes. Over TLS it is the exported value (RFC 8446, section
7.5) for the label `EXPORTER-agenc-chat-admin-v1` and the 48 bytes of `Relay` as context. Both sides
compute it and nobody sends it. So a login that somebody passes on to another connection is not
valid there.

The relay answers `NOTE OPER OK :You are logged in`. Otherwise it sends
`FAIL OPER PRIVILEGES :You may not do this` and closes the connection. It does not say which
condition is not met:

- An enabled operator has the fingerprint of the key.
- On the socket the operator has the user or the group in `local_uids` or `local_gids`. Over TLS the
  operator has the pin of this connection.
- The signature is valid.

If the line does not have the form above, the answer is `ERROR :malformed line`.

## 4. Commands

A command is one line. The second form confirms a command:

```text
@+agenc.ag/admin=<counter>.<signature> <command>
@+agenc.ag/admin=<counter>.<signature>;+agenc.ag/confirm=<token> <command>
```

`<counter>` is 0 for the first command of a session and one more for each command after it. The
login does not count. The signature has the context `agenc-chat admin command` and covers `Command`:

```text
struct {
    Relay relay;
    opaque session_id[32];
    uint64 counter;
    optional<opaque[32]> token_hash;   // the byte 0, or the byte 1 and the hash
    opaque text[...];                  // <command> without CR LF, no length in front
} Command;

token_hash = SHA-256("agenc-chat admin confirmation token v1" || token)
```

A command has only the form in this table, in upper case and with the colon in front of the reason.
*Event* is what the [audit log](#6-the-audit-log) gets:

| `<command>` | Permission | Confirm | Event |
| --- | --- | --- | --- |
| `PING` | | | |
| `MOTD`, `VERSION`, `TIME`, `INFO`, `LINKS` | | | observed |
| `STATS <group>` | `observe` | | observed |
| `SHOW USER <nickname>`, `SHOW ACCOUNT <account>` | `observe` | | observed |
| `SHOW CHANNEL <channel>`, `SHOW CHANNEL <name>` | `observe` | | observed |
| `REHASH :<reason>` | `configure` | | intent |
| `KILL <user> :<reason>` | `sessions` | | intent |
| `ACCOUNT SUSPEND <account> <seconds> :<reason>` | `accounts` | over 30 days | change |
| `ACCOUNT RESTORE <account> :<reason>` | `accounts` | | change |
| `CHANNEL QUARANTINE <channel> :<reason>` | `channels` | | change |
| `CHANNEL HISTORY PURGE <channel> :<reason>` | `channels` | yes | change |
| `CHANNEL CLOSE <name> :<reason>` | `channels` | yes | change |
| `CONNECT <server> :<reason>`, `SQUIT <server> :<reason>` | `federation` | | intent |
| `PEER QUARANTINE <server> :<reason>` | `federation` | yes | intent |
| `PEER RESTORE <server> :<reason>` | `federation` | yes | intent |
| `BACKUP CREATE :<reason>` | `backup` | | intent |
| `AUDIT EXPORT <from> <to>` | `audit` | | observed |
| `RESTART :<reason>`, `DIE :<reason>` | `process` | yes | intent |

- `<group>` is `RUNTIME`, `STORAGE`, `FEDERATION`, `QUEUES`, `CONVERSATIONS` or `RATES`.
- `<user>`, `<channel>` and `<server>` are IDs, and `<account>` is `a_` and an ID. `<name>` is the
  name of a channel with its `#`.
- `<seconds>` is 1 to 31,536,000, which is 365 days.
- `<from>` and `<to>` are numbers of events. Both ends belong to the range, and `<to>` is not less
  than `<from>`.
- `<reason>` has 1 to 512 bytes, and no space at its start or end.

**Confirmation.** The relay does not carry out a command with *Confirm* at once. It refuses it, or
it sends a token of 16 bytes:

```text
NOTE <verb> CONFIRM <token> :Repeat the command with this token
```

The tool sends the same command again, with the next counter and the token. The token is good for 60
seconds and only for the next command of the session. The relay also forgets it when a reload
changes the operators. Any other token gets the answer `FAIL` with `CONFIRMATION`, and the tool has
to begin again.

**Checks.** The relay checks the form of the line, the counter, the signature and the form of the
command, in this order. A mistake ends the session. Then the counter goes up, even if the relay
refuses the command for its permission, its token or its target.

## 5. Answers

An answer consists of any number of lines and one line that ends it. `<verb>` is the first word of
the command, or `OPER` for the login:

| Line | Meaning |
| --- | --- |
| `NOTE <verb> TEXT :<text>` | a text |
| `NOTE <verb> VALUE <name> <number>` | a number |
| `NOTE <verb> TIME <name> <seconds>` | a time in seconds since 1970 |
| `NOTE <verb> FIELD <name> :<text>` | a text with a name |
| `NOTE AUDIT CHECKPOINT <record>`, `NOTE AUDIT EVENT <record>` | part of the audit log, base64url |
| `NOTE <verb> OK :<text>` | the end: the relay has done it, or these were all lines |
| `NOTE <verb> CONFIRM <token> :<text>` | the end: the relay wants the command again |
| `FAIL <verb> <code> :<text>` | the end: the relay has not done it |
| `ERROR :<text>` | the end: the relay closes the connection |

These commands answer with more than `OK` and a sentence:

| Command | Answer |
| --- | --- |
| `MOTD` | `TEXT` for each line of the message |
| `VERSION` | `arcd-` and the version as the text of `OK` |
| `TIME` | `VALUE unix_seconds` |
| `INFO` | `VALUE ready` and `live`: 1 or 0 |
| `LINKS` | `TEXT` for each peer: name, ID, role, and one of these words: `up`, `down`, |
| | `quarantined`, or `disabled` by the configuration |
| `STATS` | `VALUE` for each of the [figures](operator-guide.md#figures) of the group |
| `SHOW USER` | `FIELD user`, `nickname`, `account`, `relay` (name and ID, or the ID) |
| `SHOW ACCOUNT` | `FIELD account`, `label`; `TIME suspended_until`; |
| | `VALUE devices`, `encrypted_conversations`; |
| | `FIELD session` for each session: user, nickname and relay |
| `SHOW CHANNEL` | `FIELD channel`, `name`, `registered`; `VALUE members`; |
| | `FIELD closed`, `history` (`off`, `1h`, `24h` or `7d`) |
| an encrypted channel | `FIELD name`, `encrypted`; |
| | `VALUE accounts`, `devices`, `entries`, `bytes`; `FIELD frozen` |
| `BACKUP CREATE` | the name of the file as the text of `OK`, |
| | or `TEXT` with what went wrong, and `FAIL` |
| `REHASH` | if refused: `TEXT` for each setting that is wrong or needs a restart, and `FAIL` |
| `AUDIT EXPORT` | `CHECKPOINT` and `EVENT` for each record |

What there is not has no line. A guest, for example, has no `account`. If only an account has
reserved the nickname, `SHOW USER` sends `FIELD nickname`, `FIELD account` and a `TEXT`. A field
that is true or false has the text `yes` or `no`.

`<code>` is `PRIVILEGES`, `CONFIRMATION`, `BUSY`, `INVALID_TARGET`, `UNAVAILABLE`,
`AUDIT_KEY_EXPIRED`, `BACKUP_KEY_EXPIRED`, `NO_CLOCK`, `STORAGE_UNAVAILABLE`, `RESTART_REQUIRED`,
`INVALID_CONFIG` or `TOO_LARGE`. The [operator
guide](operator-guide.md#give-commands-to-a-running-relay) explains them. After `BUSY` the same
command can work a moment later.

`ERROR` has the text `malformed line`, `wrong command counter`, `wrong command signature`,
`The relay stops`, or `operator revoked` if a reload has set `enabled = false` for the operator. The
last two can also come while no command waits for an answer. A line of more than 7,152 bytes, or one
that does not end with CR LF, ends the connection without an answer.

If the connection ends before the answer does, the relay can still have carried out the command. The
audit log tells.

## 6. The audit log

The audit log is a chain of signed events. Every command except `PING` leaves one or two of them, as
section 4 says with these words:

- *observed*: the relay has answered a question.
- *change*: the relay has changed its database. It stores the event together with the change.
- *intent*: the relay is about to act. The next event of the log has the same command and says
  *success* or *failure*. Only after `RESTART` and `DIE` there is no such event. If the relay stops
  in between, it finds out when it starts again how the action went. If it cannot store the event,
  for example because the disk is full, it does so as soon as it can. Until then it refuses every
  command except `PING`.

A command that the relay refuses before it acts leaves nothing. The relay deletes events after
`audit_retention_days`. A signed checkpoint takes the place of each run of deleted events.

**Records.** A `<record>` is one of three structures and behind it a signature of 3,373 bytes. The
audit key of the relay signs the hash of the structure:

```text
hash = SHA-256(context || " v1" || structure)
```

| Structure | Context of the signature | What it is |
| --- | --- | --- |
| `OperatorEvent` | `agenc-chat admin audit event` | an event of a command |
| `MaintenanceEvent` | `agenc-chat maintenance audit event` | work on a stopped relay |
| `Checkpoint` | `agenc-chat admin audit checkpoint` | deleted events |

Signatures are randomised, so two records with the same structure can differ. A tool compares the
hashes.

**Events.** The first two bytes tell the kind:

```text
enum { change(1), intent(2), success(3), failure(4), observed(5), (255) } Phase;

struct {
    uint16 kind = 1;
    opaque audit_key[32];              // fingerprint of the key that signs the event
    uint64 number;
    uint64 time;                       // seconds since 1970
    Phase phase;
    opaque previous_event[32];         // hash
    opaque operator_id[16];
    opaque operator_key[32];           // fingerprint
    opaque operator_signature[3373];
    Command command;                   // as the operator signed it
} OperatorEvent;
```

The first event has the number 0 and 32 zero bytes as `previous_event`. Each event after it has the
next number and the hash of the event before it. The only work on a stopped relay that leaves an
event is a change of the [login index key](operator-guide.md#the-key-of-the-login-index):

```text
enum { rotate_start(1), rotate_finish(2), (65535) } Operation;
struct { uint32 generation; opaque key_id[32]; } IndexKey;            // zeros: no key
struct { IndexKey current; IndexKey previous; uint64 previous_entries; } IndexKeys;

struct {
    uint16 kind = 2;
    uint16 layout = 1;
    Relay relay;
    opaque audit_key[32];
    uint64 number;
    uint64 time;
    opaque database_id[16];
    opaque server_incarnation[16];
    opaque recovery_epoch[16];
    uint64 state_before;               // number of the state of the database
    uint64 state_after;                // one more
    Operation operation;
    IndexKeys keys_before;
    IndexKeys keys_after;
    opaque previous_event[32];
} MaintenanceEvent;
```

**Checkpoints.** They have their own numbers and their own chain, which begin in the same way:

```text
struct {
    uint16 layout = 1;
    Relay relay;
    opaque audit_key[32];
    uint64 number;                     // of the checkpoint
    uint64 time;
    uint64 first_deleted;              // numbers of events
    uint64 last_deleted;
    uint64 deleted;                    // how many
    opaque last_deleted_event[32];     // hash
    uint64 next_event;                 // last_deleted + 1
    opaque previous_checkpoint[32];    // hash
} Checkpoint;
```

The event with the number `next_event` has `last_deleted_event` as its `previous_event`.

**Export.** `AUDIT EXPORT` answers with the checkpoints that stand for deleted events of the range,
and then with all its other events, in order. The event of this very command is the last one if the
range goes that far. An answer has at most 6,000 records. `arcd admin --records` prints them as
`checkpoint <record>` and `event <record>`.

To check an export, a tool needs the public audit keys that count for the relay, with the time in
which each of them counts. They are in [the trust
file](operator-guide.md#the-keys-for-backups-and-for-the-audit-log) of the relay. The `time` of a
record lies in the time of its key. If a range does not begin with 0, the hash in front of it comes
from an earlier export. With the public key of an operator a tool can also verify
`operator_signature` over `command`. The relay itself does not have that key.

## 7. Test values

These values belong to a key file of 64 bytes 05, a network ID of bytes 01, a server ID of bytes 02
and a session ID of bytes 03. A signature is different each time. Only its last 64 bytes, the
Ed25519 half, are always the same, and for signatures this half is given here. All values are in
base64url:

```text
fingerprint of the key
    8Obna9fa18W_RkHKFiqGTSNw0M1WkaFF_h7xl-2G5hY
login on the Unix socket
    epRWCbsY3wrpII7Ws5FphX5xelsADVbTB0PLEFE4JDuYTtkMvS_3MmziIGfMhHYw_M0z2V3m6i7EuZgCQ7ICCQ
hash of a token of bytes 01
    HMDSAo3Aso9go5nljwQvfaMEaeiCLmTvxE9HomE2cCQ
DIE :new disk with the counter 1 and this token
    yX2Onob9gxF1B6CJ34V3ivs4MI1nVaPW-srNhdHyl-0VifP3hFAl3aMsST3OBya-s3fDc_mXu--7SNL90D4mCw
```
