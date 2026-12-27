# Client protocol

This document is for people who write a client for an AgenC Relay. It describes how a client finds a
relay, connects, registers and logs in, what every command does, and what the relay answers. What is
inside encrypted conversations is in [Encrypted conversations](encrypted-conversations.md), and the
settings of a relay are in [Configuration](configuration.md). A number with the name of a setting
behind it is the default of this setting.

In the examples `C:` is a line from the client and `S:` a line from the relay. They come from a
running relay with the name `chat.example`, and `…` stands for text that was cut out. In a grammar
`<x>` is a value, `[x]` can be left out, and `a|b` is a choice. *Base64url* is the encoding of RFC
4648, section 5, without padding; unused bits at the end must be zero. Byte formats use the notation
of [section 2.4 of Encrypted conversations](encrypted-conversations.md#24-encoding).

Rust code for the formats is in the crates `agenc-relay-client-support` (section 2),
`agenc-relay-transport` (3), `agenc-relay-client-wire` (4 to 13) and `agenc-relay-auth` (6).

## 1. Overview

A client opens one TLS connection to a relay and keeps it. Both sides send lines of text over it.
The commands are those of IRC with the extensions of IRCv3, but you need to know neither.

1. The client connects and checks the key of the relay ([3](#3-transport)).
2. With `CAP` it asks what the relay offers, and chooses from it ([5.2](#52-capabilities)).
3. If the person has an account, it logs in with `AUTHENTICATE` ([6](#6-logins)).
4. It names itself with `NICK` and `USER`, and gets a welcome ([5](#5-registration)).
5. It sends commands, for example `JOIN` to enter a channel and `PRIVMSG` to write
   ([8](#8-commands)). The relay sends answers ([10](#10-answers)) and what other people do.
6. The relay ends the connection with the line `ERROR` ([12](#12-the-end-of-a-session)).

[Section 14](#14-examples) shows this. With the welcome a *session* begins. There are three kinds:

- A **guest** has a nickname as long as the connection lasts. An operator can refuse guests.
- A session of an **account** has logged in with a login name and a password. An account has an ID
  that never changes. It can own registered channels, reserve nicknames and keep contacts.
- A session of a **device** has logged in with a key that only this device has. A device belongs to
  an account and can do all that the account can. Only devices take part in encrypted conversations.
  The relay can read all other messages.

A network has one relay that holds its state, the *coordinator*. It can have more relays, the
*edges*, which pass on to the coordinator what their clients want. A client can connect to any of
them. [Section 10.3](#103-the-relays-of-a-network) has the few differences.

## 2. Finding a relay

### 2.1 The onboarding descriptor

`arcd print-onboarding` prints a text with the addresses and keys of a relay for its users:

```text
AGENC-CHAT-CONNECT/1
network-id=0ifkKIM4DVhNR6m1vtQR8srVFwnlmdQ1vaAY55dFBRc
server-name=chat.example
dns-endpoint=chat.example:46697
dns-tls-spki-sha256=frRZfScIDX6nQIROW9P-U6M98d5197S2Ca8mNu-9e3k
account-service-public-key=n2kGuGcED9hbbFMXQOIOxFNTiSQ1oMrHXpGZwDDKYNan2Dijvhx…
```

| Line | Value |
| --- | --- |
| `network-id=` | the ID of the network, 32 bytes in base64url |
| `server-name=` | the name of the relay, with which its lines begin |
| `dns-endpoint=` | `<DNS name or IPv4 address>:<port>`. Can be missing |
| `dns-tls-spki-sha256=` | the pin of this endpoint. Can be missing |
| `onion-endpoint=` | `<56 characters>.onion:<port>`. Can be missing |
| `onion-tls-spki-sha256=` | the pin of that endpoint, always there together with it |
| `account-service-public-key=` | the key for [sealed messages](#62-sealed-messages), 1,216 bytes |

A *pin* is the SHA-256 of the SubjectPublicKeyInfo of the certificate. The lines have this order,
and at least one endpoint is there. Every line ends with LF, the last one too. The text has at most
4,096 bytes. A client must refuse a text with other lines, with CR, blanks or comments, or with a
value in another form. A DNS name is in lower case and has a dot. A port has no leading zero.

The descriptor is no secret. But whoever can change it on its way can pretend to be the relay.

### 2.2 The invitation

A relay can demand an invitation from everybody who makes an account (`registration = "invite"`).
`arcd account-invite create` prints one: the line `AGENC-CHAT-INVITATION/1`, the line
`invitation=<131 characters>`, and then all lines of the descriptor. The characters are base64url
for 98 bytes: `uint16 version` with the value 1, `opaque network_id[32]`, `opaque invite_id[16]`,
`uint64 not_before` and `uint64 expires_at` in Unix seconds, and a secret `opaque code[32]`.

An invitation makes one account. It is valid from `not_before` until just before `expires_at`, at
most 30 days. A client can check the network and the time itself.

## 3. Transport

### 3.1 TLS

There is no port without TLS. The relay accepts only TLS 1.3 with the key exchange `X25519MLKEM768`
and one of the cipher suites `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_256_GCM_SHA384` and
`TLS_AES_128_GCM_SHA256`. The client must offer the application protocol (ALPN) `agenc-chat/1`, or
`http/1.1` for WebSocket. If it offers only others, it gets the alert `no_application_protocol`. If
it offers none, the relay closes the connection.

The relay asks for no client certificate, does not look at the server name in the handshake (SNI)
and gives out no session tickets. The handshake has to be finished within 10 seconds.

The client must check the key of the relay:

- If the descriptor has a pin for the endpoint, the key in the certificate must have this pin. The
  names, dates and issuers in the certificate do not count. A relay that makes its certificate
  itself has an ML-DSA-65 key, so the client must offer the signature scheme `mldsa65` (0x0905).
- Without a pin the certificate must be valid for the DNS name of the endpoint, according to the
  certificate authorities of the client's system.

A relay that is full lets a new connection wait without an answer, or closes it before the handshake
without a word. So a client needs a time limit of its own. A connection is closed in the same way if
its IPv4 address or IPv6 /64 already has 16 (`direct_connections_per_address`), or if too many come
from one IPv4 /24 or IPv6 /56: 8 at once, and then one in a second (`new_direct`).

Each side ends its direction with the TLS alert `close_notify`. A connection that ends without it
was cut off, and its last lines may be missing.

### 3.2 Tor

An onion endpoint is reached through Tor. The client asks a local Tor by SOCKS5 to connect to the
`.onion` name (address type 3), and then makes the handshake of section 3.1. This endpoint always
has a pin. A client can also reach the DNS endpoint through Tor, but must not look up its name.

The client should send a fresh random user name and password in the SOCKS5 login for each
connection, so that Tor does not use one circuit for several connections. When Tor fails, it must
not connect directly. That would show the address that the person wants to hide.

### 3.3 WebSocket

A page in a browser cannot open a TLS connection of its own. An operator can add an endpoint for it,
`wss://<host>:<port>/arc`, which is not in the descriptor. TLS is that of section 3.1, but the
browser checks the certificate, so an authority that it trusts has to sign it. After the upgrade
everything in this document is the same, with two exceptions. A page cannot read the TLS exporter
and so cannot log in as a device ([6.6](#66-the-device-login)). And a message that is too long, is
not UTF-8 or has CR, LF or NUL in it ends the connection without an `ERROR` line.

- The request is `GET /arc` of HTTP/1.1 with WebSocket version 13. The client offers the subprotocol
  `text.ircv3.net`, `binary.ircv3.net` or both. The relay takes the first one in the list that it
  knows, and ignores offers of extensions.
- `Origin` must be equal to one of the configured `allowed_origins`, byte by byte. Without `Origin`
  the request is refused, unless the endpoint has `allow_missing_origin = true`.
- A request with cookies or HTTP authentication is refused. A browser adds the cookies of a host by
  itself, so the endpoint needs a host name for which no cookies are set.

Each message is one line in UTF-8, without CR and LF. `text.ircv3.net` uses text messages and
`binary.ircv3.net` binary ones. Messages can be fragmented, and empty ones are ignored.

The relay refuses an upgrade with a status and no body: 400 (malformed, no known subprotocol, or
with a cookie, authentication or a body), 403 (origin), 404 (another path, or `/arc` with a query),
405 (not `GET`), 408 (after 5 seconds), 414 (a request line over 2,048 bytes), 426 (another
WebSocket version) or 431 (a field over 4,096 bytes, over 64 fields or 16,384 bytes in all).

It closes a WebSocket with 1000 (the session has ended, also after an `ERROR` line), 1002 (no mask,
compression, the wrong kind of message, or CR, LF or NUL in it), 1007 (not UTF-8), 1009 (more than
8,701 bytes, or more than 4,094 bytes of tags) or 1011 (a fault of the relay).

## 4. Lines

### 4.1 The form of a line

```text
[@<tags> ][:<prefix> ]<COMMAND>[ <parameter>]…[ :<last parameter>]<CR><LF>
```

A line is UTF-8 text and ends with CR LF. A parameter is not empty, has no spaces and does not begin
with a colon. Only the last one can be written behind ` :`, and then it can be empty, have spaces
and begin with a colon. A line has at most 15 parameters.

Where a parameter needs no colon, it means the same with and without one: `AWAY gone` is
`AWAY :gone`, and `JOIN :#garden` is `JOIN #garden`. This is so for every command, and a client
reads the lines of the relay in the same way. The grammars of this document show the colon where a
text can need it.

A client sends no prefix. Its commands are ASCII letters in upper or lower case, but words behind
them, such as `LS` or `LATEST`, only in upper case. The relay ignores empty lines. Every line of the
relay has a prefix: the name of the relay, which has at most 127 characters, or the mask of the
person who caused the line ([7.2](#72-masks)).

A *numeric* is an answer that has a number of three digits as its command, such as `:chat.example
331 alice #garden :No topic is set`. Its first parameter is the nickname of the client that gets it,
or `*` if it has none. The tables of this document leave this parameter out. Programs decide by
numbers and codes; the text behind the colon is for people. A client ignores unknown lines and tags.

| Limit | Bytes |
| --- | ---: |
| A line with CR LF | 8,703 |
| A line without CR LF | 8,701 |
| The tags of a client, without `@` and the space | 4,094 |
| The tags of the relay itself; the client-only tags that it passes on | 4,094 each |
| All tags with `@` and the space | 8,191 |

### 4.2 Tags

Tags stand before a line as `<key>=<value>`, separated by semicolons. A key is `<name>` or
`<vendor>/<name>`, and may begin with `+`. A name has letters, digits and `-`, and a vendor is a DNS
name. No key can be there twice. A tag without a value needs no `=`. In a value `;` is written `\:`,
a space `\s`, `\` as `\\`, CR `\r` and LF `\n`.

A client sends two kinds of tags. `label` marks a command ([4.6](#46-labels-and-batches)). Tags with
a `+` are *client-only*: the relay passes them on with a message and does not look at them. It drops
all others without an error. A line can have 16 client-only tags. A key can have 255 bytes with its
`+`, a value 256, and all of them together 1,024.

A *message* is a `PRIVMSG`, `NOTICE` or `TAGMSG`. With the capability it comes with these tags:

| Tag | Capability | Value |
| --- | --- | --- |
| `msgid` | `message-ids` | the ID of the message, 22 characters |
| `time` | `server-time` | `2026-12-25T08:52:27.340Z`, always with milliseconds |
| `account` | `account-tag` | the public label of the sender's account, if it has one |
| `+…` | `message-tags` | the client-only tags of the sender |

### 4.3 Faults

A line that the relay cannot use gets an error, and the connection goes on. This is so for a line
that is too long or not UTF-8, for bad tags, a prefix and too many parameters. The error names the
command and has the label, if the relay can read them.

Three faults end the connection, because it is not clear any more where a line begins or what
belongs together. The relay carries out the lines before the fault, and then sends one last line.

| Fault | Last line |
| --- | --- |
| LF without CR, or CR without LF | `ERROR :A line does not end with CR LF` |
| a NUL character | `ERROR :A line contains NUL` |
| a wrong `CONV` line ([8.8](#88-conv)) | `ERROR :A CONV line is broken or out of turn` |

### 4.4 Rates

The relay limits how often something can happen. By default

- a connection can send 24 lines at once before the welcome, and then one in a second;
- a session can send 20 lines at once, and then 4 in a second. `CONV` lines do not count here
  ([8.8](#88-conv));
- a guest can send 4 messages at once, and then one in 2 seconds; an account 10, and then 2 in a
  second; and everybody together 40 to one channel, and then 10 in a second;
- a session can make 2 large queries at once, and then one in 5 seconds. These are `NAMES`, `LIST`,
  `WHO`, `WHOIS`, `WHOWAS`, `ACCT SETTINGS` and `CHATHISTORY`. A `LIST` that shows more than 20
  channels counts as two.

What is used up comes back evenly: with 4 in a second, one line every 250 milliseconds. There are
also rates for connections, logins, new accounts and the keys of channels.
[Configuration](configuration.md#limitsratename) has all of them.

A message to several targets counts once for its sender, and once for each of the channels. For a
channel only the messages of those count who may speak there.

A command over the limit is not carried out. The answer is `SERVER_BUSY`, or `263` without
`standard-replies` ([10.1](#101-errors-and-notes)). Only a `JOIN` with more keys than the client can
try now is carried out for the other channels ([8.2](#82-channels)). A login over the limit fails
with `904`. `QUIT` and the `PONG` to the last `PING` of the relay do not count.

A client should hold its lines back by itself, and stay a little below the rates: on the way, lines
can come closer together than they were sent.

### 4.5 Too much at once

The relay carries out the lines of a client in their order. It reads the next line of a connection
only while fewer than 32 lines or 32 KiB are not answered yet (`requests_per_connection` and
`parsed_arena_bytes`). What a client sends beyond that waits in the connection, and nothing is
refused because of it.

Lines for a client that reads too slowly wait as well, up to 4,096 lines or 1 MiB
(`client_output_bytes`). When this is full, the relay drops them all and closes the connection with
`ERROR :Closing connection: too much data is waiting`. It also closes a connection on which it can
send nothing for 30 seconds.

A long answer therefore comes in parts, the next one when less than half of this space is taken. A
client that needs more than a minute for one part or more than ten minutes for all of them does not
get the rest: the answer ends with `QUERY_EXPIRED` ([10.1](#101-errors-and-notes)).

A relay that is short of memory refuses large queries and new channels as busy, and in the worst
case also a line that would have to wait.

### 4.6 Labels and batches

With the capability `labeled-response` a client can write `@label=<text>` before a command, with a
text of up to 64 bytes. Then exactly one line of the answer has the same label: its only line, or
the `BATCH` line with which a longer answer begins, or `ACK` if there is nothing to say. Answers to
lines before the welcome have no label.

A *batch* holds lines together. It begins with `BATCH +<name> <type>` and ends with `BATCH -<name>`,
and each line in it has the tag `batch=<name>`. Other lines can stand between them. There are two
types: `labeled-response`, and `chathistory <channel>` for messages from the history, which come in
a batch without a label too. [Section 14](#14-examples) shows both.

## 5. Registration

### 5.1 The steps

A connection becomes a session when it has a nickname (`NICK`), has sent `USER`, has sent the access
token (`PASS`) if the relay wants one, and is not negotiating. `CAP LS` and `CAP REQ` begin the
negotiation, and `CAP END` ends it. A client that does not begin it need not end it.

A client has 60 seconds for this after the TLS handshake. Then the relay closes it with `ERROR
:Registration timed out`. Before the welcome the relay accepts only `CAP`, `AUTHENTICATE`, `PASS`,
`NICK`, `USER`, `PING`, `PONG` and `QUIT`, and answers `451` to everything else.

A client can send these lines at once, without waiting for each answer, and other commands behind
them. The relay carries those out after the welcome. If the client does not get its nickname, they
get `451`.

### 5.2 Capabilities

A *capability* is a feature that changes what the relay sends or accepts. A client enables what it
understands. [Section 13.1](#131-capabilities) lists them.

| Line | Meaning |
| --- | --- |
| `CAP LS 302` | what does the relay offer? Names can have values, such as `agenc.ag/e2ee=1` |
| `CAP LS` | the same in one line and without values |
| `CAP REQ :<names>` | enable these, and disable those with a `-` before the name |
| `CAP LIST` | what is enabled? |
| `CAP END` | the end of the negotiation |

`302` is the version of this negotiation. A higher number counts as `302`, and a lower one as none.
The answers begin with the nickname or `*`, as numerics do. For version 302 an offer can take
several lines, and all but the last have a `*` before the list ([14.1](#141-a-guest)).

A `CAP REQ` is carried out as a whole (`CAP * ACK :<names>`) or not at all (`CAP * NAK :<names>`).
The reasons for `NAK` are a name that the relay does not offer, a capability without another one
that it needs, `-cap-notify` after `CAP LS 302`, and a list of more than 338 bytes. All names
together are shorter than this. The names stand without values and with one space between them.

`CAP REQ` and `CAP LIST` work after the welcome too. The offer does not change during a connection.

### 5.3 PASS, NICK and USER

- `PASS <token>`: some relays want an access token of 43 characters. The client sends it once and
  before `USER`. If it is wrong, or if there is none when `NICK` and `USER` have come, the relay
  sends `464` and `ERROR :Access token rejected` and closes the connection. Other relays ignore a
  `PASS`.
- `NICK <nickname>`: a nickname that is free is kept for the connection, without an answer. `433`
  means that somebody uses it or has reserved it, and `432` that it is not a nickname
  ([7.1](#71-names)). The client then sends another `NICK`. At an edge `433` can also come at the
  end of the registration. A nickname that the account has reserved, or that the device still has
  from its last session, is free only after the login. So the client logs in first.
- `USER <user> <x> <y> :<real name>`: the first three must be there and have no effect. The real
  name can be empty. The relay removes control characters and extra spaces from it. Others see it
  in `WHOIS`.

### 5.4 The welcome

| Lines, in this order | Content |
| --- | --- |
| `001`, `002`, `003`, `004` | a greeting |
| `005`, three or four times | what the relay supports ([7.6](#76-isupport)) |
| `251`, `254`, `255`, `266` | the answer to `LUSERS` ([8.5](#85-the-relay)) |
| `375`, `372` …, `376` | the message of the day; only `422` if there is none |
| `900` | only after a login: the mask of the client and the public label of its account |

If the relay cannot take the client, it ends the connection instead:

- `ERROR :Registration rejected` if it takes no guests (`allow_guests = false`), if the account is
  suspended or has too many sessions, or if since the login its password has changed or the device
  was removed. An account can have 8 sessions without a device (`sessions_per_account`).
- `263 USER`, or `FAIL * REGISTRATION_REQUIRED` with `standard-replies`, and then the same `ERROR`
  if it is short of memory and takes no guests for now.
- `263 USER`, or `FAIL USER SERVER_BUSY`, and then the same `ERROR` if it cannot take anybody now,
  for example because its disk is full.
- `263 USER`, or `FAIL USER NETWORK_UNAVAILABLE`, and then the same `ERROR` if it does not reach the
  coordinator.
- A `NOTICE`, or `FAIL USER UNAVAILABLE`, and then the same `ERROR` if the link to the coordinator
  breaks before the welcome.

## 6. Logins

### 6.1 The exchange

A client logs in before the welcome, while the capability `sasl` is enabled and the negotiation goes
on. There are three mechanisms: `AGENC-CREATE` makes an account and logs in to it
([6.4](#64-a-new-account)), `AGENC-PASSWORD` logs in with login name and password
([6.5](#65-the-password-login)), and `AGENC-DEVICE` with the key of a device
([6.6](#66-the-device-login)).

The client names the mechanism and gets a `+`. It sends its first message and gets an answer, sends
its second message and gets another answer, if any, and then the result. This is a password login:

```text
C: CAP REQ :sasl standard-replies
S: :chat.example CAP * ACK :sasl standard-replies
C: AUTHENTICATE AGENC-PASSWORD
S: :chat.example AUTHENTICATE +
C: AUTHENTICATE GxaC9zad8VOx…jnurMw               1,648 bytes in 2,198 characters
S: :chat.example AUTHENTICATE jd1s3cGWInDx…m9Zd1E   560 bytes in 747 characters
C: AUTHENTICATE _DythdBDLgDf…r-1wjA
S: :chat.example AUTHENTICATE VVGz8ulUOUnO…vCpuH8
S: :chat.example 903 * :SASL authentication successful
C: CAP END
```

Messages are binary and travel in base64url, in chunks of 8,192 characters, which are 6,144 bytes,
one in each `AUTHENTICATE` line. A shorter chunk ends the message. If the last chunk is full, or the
message is empty, `AUTHENTICATE +` ends it. A client can send at most 16,384 bytes in a message.

| Result | When |
| --- | --- |
| `903` | the login has succeeded |
| `904` | it has failed, the message is not base64url, or the client cannot log in now |
| `905` | the message is too long |
| `906` | the client gave up with `AUTHENTICATE *`, `CAP END` or `CAP REQ :-sasl` |
| `907` | the connection has already logged in |
| `908` and `904` | the relay does not have this mechanism; `908` names those that it has |

If the account service cannot be reached or a rate is used up, `FAIL AUTHENTICATE UNAVAILABLE :…`
comes before the `904`, but only with `standard-replies`. Then it makes sense to try again later.
Without that line the login itself was refused.

A connection has 3 attempts. Further ones get `904` at once. There can be 60 seconds between the two
messages of the client. After `CAP END` during a login the client is registered as a guest.

### 6.2 Sealed messages

The messages of `AGENC-CREATE` and `AGENC-PASSWORD` are for the account service, which runs at the
coordinator. The client seals them to its key from the descriptor, so that no other relay on the way
can read them. [Section 2.2 of Encrypted
conversations](encrypted-conversations.md#22-signatures-and-sealing-outside-mls) says how; the
number of the KEM is 0x647a. Only the client that sent a request can open the answer.

```text
request = encapsulated_key[1120] || ciphertext[512] || tag[16]           // 1,648 bytes
info    = "agenc-chat account <step> request v1" || network_id[32]

answer  = salt[32] || ciphertext[512] || tag[16]                         //   560 bytes
secret  = Export("agenc-chat sealed reply", 32)                          // of the HPKE context
prk     = HKDF-Extract(salt, secret)                                     // with SHA-256
key     = HKDF-Expand(prk, "key", 32)                                    // for ChaCha20-Poly1305
nonce   = HKDF-Expand(prk, "nonce", 12)
aad     = "agenc-chat account <step> answer v1" || network_id[32]
```

`<step>` is `create start`, `create finish`, `login start` or `login finish`. The plaintext always
has 512 bytes: one of the structures below and then zeros. Both sides refuse other bytes there. A
vector `<a..b>` in these structures begins with its length in one byte.

### 6.3 Login names and passwords

A *login name* has 3 to 64 bytes in the form that the profile `UsernameCaseMapped` of RFC 8265 gives
it, for example with small letters. The client applies it, and the relay refuses other forms.

The relay never sees a password. The client proves it with OPAQUE (RFC 9807), in this configuration:

- OPRF ristretto255-SHA512, and OPAQUE-3DH with ristretto255 and SHA-512;
- key stretching with Argon2id 0x13: 64 MiB, 3 passes, 4 lanes, 16 zeros as salt, 64 bytes out;
- the context `agenc-chat account authentication v1` and then `network_id[32]`;
- `credential_id[32]` as the identity of the client, and `network_id[32]` as that of the server.

The password is the UTF-8 text that the person typed. A client should take new passwords only with
12 to 1,024 bytes, because the relay cannot check them.

### 6.4 A new account

The client first makes the [root key](encrypted-conversations.md#31-the-root-key) of the account.

```text
struct {                             // "create start", the first message
    opaque login<3..64>;
    opaque registration_request[32];
    opaque invitation<0..98>;        // section 2.2, or empty
} CreateStart;

struct {                             // its answer
    opaque transaction[16];          // names the exchange in the second message
    opaque credential_id[32];
    opaque registration_response[64];
} CreateChallenge;

struct {                             // "create finish", the second message
    opaque transaction[16];
    opaque registration_record[192];
    opaque root[32];                 // the fingerprint of the root key
} CreateFinish;

enum {
    created(0),
    login_taken(1),                  // another account has this name, or had it in the last 30 days
    closed(2),                       // nobody can make an account here
    invitation(3),                   // it is missing, wrong, expired or used
    expired(4),                      // the exchange is too old. The client starts again
    (255)
} CreateStatus;

struct {                             // its answer
    CreateStatus status;
    select (status) { case created: AccountId account; default: struct {}; };
} CreateResult;
```

After `created` comes `903`, and after every other status `904`. The connection has now logged in to
the account, but without a device. To take part in encrypted conversations the client makes a
device, signs a [roster](encrypted-conversations.md#33-the-roster) with it, connects again and logs
in with `AGENC-DEVICE`. That login takes the roster to the relay.

### 6.5 The password login

A login with the password can also change something in the account.

```text
struct {                             // "login start", the first message
    opaque login<3..64>;
    opaque ke1[96];
    opaque registration_request<0..32>;    // 32 bytes for a new password, otherwise empty
} LoginStart;

struct {                             // its answer
    opaque transaction[16];
    opaque credential_id[32];
    opaque ke2[320];
    opaque registration_response<0..64>;   // 64 bytes for a new password
} LoginChallenge;

enum {
    open_session(0),                 // log in, and nothing else
    change_password(1),              // the new password counts
    replace_root(2),                 // a new root key. The account loses all its devices
    delete_account(3),               // nobody logs in
    (255)
} LoginAction;

struct {                             // "login finish", the second message
    opaque transaction[16];
    opaque ke3[64];
    LoginAction action;
    select (action) {
        case change_password: opaque registration_record[192];
        case replace_root:    opaque root[32];    // the fingerprint of the new root key
        default:              struct {};
    };
} LoginFinish;

enum {
    logged_in(0),
    refused(1),                      // a wrong proof, a suspended account, or an old exchange
    deleted(2),
    owns_channel(3),                 // not deleted: the only owner of a registered channel
    (255)
} LoginStatus;

struct {                             // its answer
    LoginStatus status;
    select (status) {
        case logged_in:
            AccountId account;
            opaque    root[32];      // the fingerprint of the account's root key
            uint64    roster_number; // the highest that a roster of it had, or 0
        default: struct {};
    };
} LoginResult;
```

After `logged_in` comes `903`, and after every other status `904`, also after `deleted`. The three
actions that change something end all other sessions of the account. What a new root key means is in
[section 3.4 of Encrypted conversations](encrypted-conversations.md#34-changing-the-root-key).

If the login name or password is wrong, the client cannot open `ke2` and sends `AUTHENTICATE *`.

### 6.6 The device login

The messages of `AGENC-DEVICE` are not sealed. [Section 4 of Encrypted
conversations](encrypted-conversations.md#4-device-login) has their structures. The client sends
`DeviceLoginStart` with 66 bytes, gets `DeviceLoginChallenge` with 72 bytes, and sends
`DeviceLoginFinish` with up to 12,464 bytes. The result follows without another answer. The
signature covers the TLS exporter of the connection with the label `EXPORTER-ARC-device-login`, an
empty context and 32 bytes. An unknown device gets a challenge too, and then `904`.

A device has at most one session. When the registration of a new one is complete, the older one ends
([12.3](#123-a-replaced-session)), and the new one can take over its nickname. How a second device
gets into an account is in [section 5
there](encrypted-conversations.md#5-linking-another-device).

## 7. Names and channels

### 7.1 Names

| Name | Form |
| --- | --- |
| Nickname | 1 to 32 letters, digits, `_` and `-`; the first is a letter or `_` |
| Channel | `#`, then 1 to 63 letters, digits, `.`, `_`, `+` and `-` |
| Public label | 1 to 32 letters, digits, `.`, `_` and `-`; the first is a letter or digit |
| Account ID | `a_` and 22 characters, 16 random bytes in base64url |
| Real name | any text of up to 64 bytes, also an empty one |

Letters are those of ASCII. Nicknames and channel names that differ only in upper and lower case are
the same. A public label is what an account calls itself. Several accounts can have the same one,
and only the ID says for certain which account it is. No chat command shows the ID of somebody else.
People tell it to each other, or a client with a device looks it up with
[`find_account`](encrypted-conversations.md#114-operations).

The relay brings a real name into the normal form of RFC 8266, where every space is the ordinary
one and none stands at an end or beside another. In this form it can have 64 bytes. The relay
refuses characters that nobody can see, such as the one that joins two emoji, and everything that is
newer than Unicode 6.3, with it many emoji.

### 7.2 Masks

A mask such as `alice!u-mlb232uzni@h-4xxdz45ncat7mp3r.invalid` is the nickname, `!u-` with 10
characters, `@h-` with 16 characters, and `.invalid`. Both parts are random and new for each
connection. The relay does not show the network address of anybody.

### 7.3 Who sees whom

`WHO`, `WHOIS`, `WHOWAS`, `ISON`, `USERHOST` and `MONITOR` tell a client only about people that it
can see: itself, everybody in its channels, accounts with public presence, and accounts with which
it is a contact on both sides. The answer for all others is the same as if they were not there.

A new account has private presence, accepts messages from accounts and refuses those from guests.
`ACCT` changes that ([8.6](#86-acct)), and an operator can set other defaults.

### 7.4 Channels and modes

Whoever joins a channel that does not exist makes it and is its owner. It starts with the modes
`+nt`, and it ends when the last member leaves. A channel that an account has registered with
`CHANCTL` stays, with its modes, topic, lists and the roles of accounts.

| Mode | Meaning | Changed by |
| --- | --- | --- |
| `n` | only members send messages. This cannot be removed | |
| `t` | only a half-operator changes the topic | half-operator |
| `i` | only who is invited can join | operator |
| `m` | only who has a role can speak | operator |
| `k <key>` | only who knows the key can join; 8 to 256 bytes, shown as `*` | operator |
| `l <number>` | the channel takes no more members than this, 1 to 65,535 | operator |
| `p` | hidden: the relay tells only members that it exists, and no guest can join | operator |
| `s` | the same as `p` | owner with an account; an operator removes it |
| `b` | masks of people who cannot join, or with `$q:` cannot speak | half-operator |
| `e` | masks of people for whom an entry in `b` does not count | half-operator |
| `I` | masks of people who can join in spite of `i` | half-operator |

A channel has `p`, `s` or neither. To join a hidden channel an account needs an invitation, an entry
in `I` or the key. Everybody else gets the answer for a channel that does not exist (`403`). Only
from the answer to a `JOIN` a person can conclude that the name is taken, because this command would
make the channel. Everybody can ask for the topic, modes, lists and members of all other channels. A
key has no comma and no space and does not begin with a colon, so that every client can send it with
a `JOIN`.

A role does not open a channel, not even for its owner. When the last member has left a registered
channel with `i`, `p` or `s`, there is nobody who could invite somebody. So an owner puts the own
account into `I` before that, with `MODE <channel> +I $a:<account ID>`.

### 7.5 Roles and lists

| Role | Mode | Sign | Can do, besides what the lower roles can |
| --- | --- | --- | --- |
| Owner | `q` | `~` | set `s`, use `CHANCTL` |
| Administrator | `a` | `&` | make administrators |
| Operator | `o` | `@` | invite, change `i m k l p` and entries with `$q:` |
| Half-operator | `h` | `%` | kick members with a lower role, change `t` and the lists |
| Voice | `v` | `+` | speak in a channel with `m` |

`MODE <channel> +<mode> <nickname>` gives a member at least this role. With `-` it takes away the
role that the member has, and leaves the next lower one: after `-o` an operator is a half-operator.
A `-` with another role than the member has is refused as `INVALID_ARGUMENT`. It takes a
half-operator to give or take a role, and nobody can give or take one above their own. In a
registered channel an account keeps its role when it leaves and comes back. In others the role ends
when the session leaves.

An entry in a list is a mask of one of these forms. A list has at most 100 entries. Nothing happens
if a client adds an entry that is there already, or removes one that is not.

| Mask | Matches | Strength |
| --- | --- | ---: |
| `$a:<account ID>` | an account | 4 |
| `$u:<user ID>` | one session. Only operators of the relay see this ID | 3 |
| `$n:<pattern>` | the nickname, in upper or lower case | 2 |
| `$c:<pattern>` | the part of the mask behind the `@` | 1 |
| `$q:<mask>` | only in `b`: who matches can join, but not speak, invite or set the topic | |

A pattern has up to 96 letters, digits, `.`, `_` and `-`, with `*` for any text and `?` for one
character. An entry in `e` helps against entries in `b` that are not stronger; one with `$q:` is as
strong as its inner mask. With a new connection a person gets around `$n:`, `$c:` and `$u:`. The
relay says so with a `NOTICE`, to all members before a change with `$n:` or `$c:`, and to the client
before it shows a list with one of them.

### 7.6 ISUPPORT

`005` names the limits of the relay in the usual form of IRC. [Section 14.1](#141-a-guest) shows all
of them. `NETWORK` is the name of the network and `AGENCNET` its ID, as in the descriptor.
`CHATHISTORY` and `MSGREFTYPES` are there only if the relay offers `draft/chathistory`.

## 8. Commands

In these grammars `<20 channels>` is a list of up to 20 channels, with commas and without spaces,
and `<4 nicknames>` the same with nicknames. No name can be in a list twice. A command with several
targets is carried out for each of them, and each refused one gets its own error, after the lines
for the others. The targets can have another order in the answer than in the command. A long list
takes several lines with the same numeric. In a topic, a reason and the text of `AWAY` a tab is the
only control character that is allowed. [Section 13.3](#133-numerics) has the parameters of the
numerics, and [section 10.1](#101-errors-and-notes) the errors that every command can have. `CAP`,
`AUTHENTICATE`, `PASS` and `USER` are in sections 5 and 6.

### 8.1 Yourself

- `NICK <nickname>` changes the nickname. The client and everybody in its channels get `:<old mask>
  NICK :<nickname>`. Errors: `432`, `433`.
- `SETNAME :<real name>` changes the real name. The client and everybody in its channels get
  `SETNAME :<real name>`, but only with the capability `setname`.
- `AWAY :<text>` says that the person is away (`306`), and `AWAY` without a text that the person is
  back (`305`). The text has up to 256 bytes. People in a common channel find it with `WHOIS`, and
  get `AWAY [:<text>]` if they have enabled `away-notify`. Who writes to the person is not told.
- `QUIT [:<reason>]` ends the session ([12.1](#121-error)). The reason has up to 256 bytes. If it
  has a control character that is not allowed, others read `connection closed` instead.
- `PING <token>` with up to 64 bytes gets `PONG :<token>` ([12.2](#122-ping-and-pong)).

### 8.2 Channels

- `JOIN <20 channels> [<keys>]` enters channels. The first key is for the first channel and so on,
  so the channels with a key come first. All members get `:<mask> JOIN <channel>`, or, with
  `extended-join`, `JOIN <channel> <label or *> :<real name>`. The client itself also gets the topic
  and, at the very end, the members, as after `TOPIC` and `NAMES`. Others can come and go in the
  meantime. A client that keeps a list of the members therefore applies what it has read since its
  own `JOIN` after the last of the names. If the relay has no room for so many members at a time,
  the answer ends with `QUERY_EXPIRED` instead, and the client asks for them with `NAMES`, channel
  by channel. The relay checks in this order: too many channels (`405`; at most 64,
  `channels_per_session`), already there (`443`), hidden (`403`), banned (`474`), not invited
  (`473`), wrong key (`475`), full (`471`). `JOIN 0` leaves all channels.
- Each key of a `JOIN` is an attempt, also if the channel has none. If the client has fewer attempts
  left ([4.4](#44-rates)), the first keys are tried. The channels of the others are refused with
  `FAIL JOIN SERVER_BUSY <channel>`, or `437`, and the client can join them later. The answer is the
  same if the relay has no room for a new channel.
- `PART <20 channels> [:<reason>]` leaves channels. The members get `PART <channel> [:<reason>]`.
- `TOPIC <channel>` shows the topic: `331`, or `332` and `333`. With `TOPIC <channel> :<topic>` a
  member sets it, up to 1,024 bytes, and with an empty text removes it. All members get this line.
  If the person who set it is no longer in the channel, `333` names the relay instead.
- `NAMES [<20 channels>]` shows the members of the channels, or of all channels of the client: first
  `353` for all channels, then `366` for each. If one of the channels does not exist or is hidden,
  there is only the error.
- `LIST [<20 channels>]` shows channels: `321`, `322` for each, `323`. The number of members is
  rounded down to 0, 1, 2, 5, 10, 25, 50 or 100. Hidden ones are left out. Without names the answer
  shows 200 channels at most, so a large network can have more.
- `INVITE <nickname> <channel>` of an operator gives a person who is not in the channel 10 minutes
  to join once in spite of `i`, `p` or `s`, but not in spite of a ban, a key or `l`. Another
  invitation starts the 10 minutes again. The operator gets `341`. The person and operators with
  `invite-notify` get `INVITE <nickname> <channel>`. A guest cannot join a channel with `p` or `s`,
  so nobody can invite one (`477`).
- `KICK <channel> <4 nicknames> [:<reason>]` removes members with a lower role, one after the other.
  The members and the person get `KICK <channel> <nickname> [:<reason>]` for each of them.
- `MODE <channel>` shows the modes of the channel (`324`) and when it was made (`329`).
- `MODE <channel> b|e|I` shows this list: `367`, `348` or `346`, then `368`, `349` or `347`.
- `MODE <channel> <changes> [<parameters>]`, for example `+tl-k 20`, makes up to 6 changes, all or
  none. No mode and no role can be set or taken away twice. The members get
  `:<mask> MODE <channel> <changes>`, but nothing if nothing has changed.
- `MODE <own nickname>` shows the modes of the person (`221`). The only one is `i`: others see only
  what section 7.3 says. It is always there.

### 8.3 Messages

- `PRIVMSG <4 targets> :<text>` sends a message of 1 to 512 bytes. A client splits longer ones.
- `NOTICE <4 targets> :<text>` does the same, but the text can be empty, and the relay never answers
  with an error. A program must not answer one by itself, or two programs could go on for ever.
- `TAGMSG <target>` needs a client-only tag and has no text. Clients with `message-tags` get it.

A target is a channel or a nickname. The others get `:<mask> PRIVMSG <target> :<text>`. The sender
gets this line only with `echo-message`, which also shows the ID and the time of the message.

Only members can write to a channel, with `m` only those who have a role, and nobody whom a `$q:`
ban matches. An operator of the relay can close a channel, and then nobody can. A direct message
reaches every guest, and an account if its settings allow it ([8.6](#86-acct)). The answer to a
message that is not delivered is `404`, or `401` or `403` if there is no such nickname or channel.

A text between two bytes 0x01 is a request of CTCP, with which clients talk to each other.
`\x01ACTION waves\x01` is shown as something that the person does. The relay passes these texts on,
but refuses the request `DCC`, because it makes clients show their addresses to each other.

### 8.4 People

These commands tell only about people whom the client can see ([7.3](#73-who-sees-whom)).

- `WHO [<nickname>|<channel>]` shows a person, the members of a channel, or without a parameter the
  client itself: `352` for each, then `315`.
- `WHOIS <nickname>` shows a person: `311`, `312`, `301` if away, `319`, `318`. If the client can
  see nobody with this name, the answer is `401`, `318`.
- `WHOWAS <nickname> [<count>]` shows who had a nickname in the last 15 minutes and has changed
  it: `314` and `312`, then `369`. With a count of up to 10 it shows several, otherwise only the
  last. It tells nothing about a person who has left, because the relay does not remember who could
  see this person. The answer is then `406`, `369`, as for a nickname that nobody had.
- `ISON <nicknames>` takes up to 15 nicknames, and `303` has those that are there.
  `USERHOST <nicknames>` takes up to 5, and `302` has their masks. Each nickname is a parameter,
  or the last parameter lists several with spaces in between.
- `MONITOR + <20 nicknames>` puts nicknames on a list of up to 100, and says for each whether it is
  there (`730`) or not (`731`). When the list is full, `734` names those that it did not take.
  Whenever something changes, the client gets another such line, with a `*` in place of its own
  nickname. If a command of the client itself is the cause, such as a `PART`, this line can come
  before or after the answer. `MONITOR - <20 nicknames>` takes them off. `MONITOR C` empties the
  list, `L` shows it (`732`, `733`), and `S` shows the state of all.

### 8.5 The relay

`MOTD` shows the message of the day, `VERSION` the version of the relay (`371`, `374`) and `TIME`
its clock (`391`). `ADMIN` and `INFO` show a text of the operator or a fixed one (`371`, `374`).

`LUSERS` tells how many users the network has (`251`, `266`) and how many channels (`254`), without
the hidden ones. How many users are connected to this relay it does not tell (`255`). `LINKS` says
only that the relay does not tell about its network. All but `LUSERS` and `LINKS` accept and ignore
a server name.

### 8.6 ACCT

These settings of an account need a login, `agenc.ag/account-controls` and `standard-replies`.

| Command | Effect |
| --- | --- |
| `ACCT SETTINGS` | shows everything below |
| `ACCT LABEL <label>\|*` | sets the public label, or removes it |
| `ACCT PRESENCE PUBLIC\|PRIVATE` | who can see the person: everybody, or as in section 7.3 |
| `ACCT GUEST-DM ALLOW\|DENY` | direct messages from guests |
| `ACCT DIRECT-MESSAGES ALLOW\|CONTACTS\|DENY` | direct messages from accounts |
| `ACCT CONTACT ADD\|REMOVE <account ID>` | contacts, up to 1,000. The relay does not check the ID |
| `ACCT NICK RESERVE\|RELEASE <nickname>` | up to 5 nicknames that only this account can use |

The answer to a change is `NOTE ACCT UPDATED`. `ACCT SETTINGS` shows the label or `*`, the presence,
`GUEST-DM` and `DIRECT-MESSAGES`, and then one line for each nickname and contact:

```text
S: :chat.example NOTE ACCT SETTINGS maria.example PUBLIC ALLOW CONTACTS :Account settings
S: :chat.example NOTE ACCT NICKNAME maria :Reserved nickname
S: :chat.example NOTE ACCT CONTACT a_T7zohA0RVM4oT_Y5zeRVRw :Contact
```

`BAD_STATE` means that somebody uses or has reserved the nickname, or that the account cannot have
more contacts or nicknames. The text says which of them. An account cannot be its own contact
(`INVALID_ARGUMENT`), but it can always write to itself. With `account-notify` people in common
channels get `ACCOUNT <label or *>` for a new label.

### 8.7 CHANCTL

These settings of a channel need an account that is its owner, and the capabilities
`agenc.ag/channel-controls` and `standard-replies`. The answer is `NOTE CHANCTL UPDATED <channel>`,
or `BAD_STATE` if the channel is not in the state for it or the network keeps no messages.

| Command | Effect |
| --- | --- |
| `CHANCTL REGISTER <channel>` | the channel stays. Only the account that made it can do this |
| `CHANCTL UNREGISTER <channel>` | the opposite, which also turns off its history |
| `CHANCTL HISTORY <channel> 1H\|24H\|7D` | keeps new messages that long ([11](#11-history)) |
| `CHANCTL HISTORY <channel> ON\|OFF` | the same with the default time of the network, or not |

### 8.8 CONV

`CONV <id> <total> <offset> :<data>` carries the requests of encrypted conversations and their
answers. It needs the capability `agenc.ag/e2ee`. [Section 11 of Encrypted
conversations](encrypted-conversations.md#11-the-service) has what is in the requests, and all rules
for the lines. The most important ones are:

- An *object* of `total` bytes is cut into lines of 6,144 bytes, and the last one has the rest.
  `offset` is where the bytes of a line begin, and `data` is base64url. The lines have no tags.
- A client numbers its requests from 1 without gaps, and up to 8 can wait for an answer. The answer
  has the number of the request. Notices of the relay have the number 0.
- A request has at most 655,360 bytes, or 16,384 if the session has no device.
- Chat lines can stand between the lines of an object, but not lines of another object.
- With the end of the session the relay gives up the requests that it has not answered yet, though
  it may have carried out the first of them. So a client that leaves waits for the answers first.

A line that breaks a rule ends the connection ([4.3](#43-faults)). An object that is not finished
ends it too, without an `ERROR` line, when none of its lines arrives for 60 seconds.

While the capability is enabled, the relay reads 2 MiB from the connection at once and then 256 KiB
in a second. If the client sends faster, its chat lines and its `PONG` wait behind the upload. So a
client should send large requests no faster than that.

## 9. Names of encrypted channels

An encrypted channel has a name like any other, and a plain channel cannot have the same one. `JOIN`
of that name is refused with `FAIL JOIN E2EE_REQUIRED <channel> :The channel is encrypted`, or
without `standard-replies` with `403` and the same text. The other channels of the command are
joined. A client with a device can join as in [section 6.6 of Encrypted
conversations](encrypted-conversations.md#66-joining). Any other client can only say so.

## 10. Answers

### 10.1 Errors and notes

With the capability `standard-replies` the errors in this table have the form `FAIL <command> <CODE>
[<context>] :<text>`. Without it they are the line in the second column. The command is `*` if the
error belongs to none. `NOTE` (information) has the same form, and also comes only with this
capability.

| Code | Without | Meaning |
| --- | --- | --- |
| `INVALID_ARGUMENT` | `461` | the parameters are wrong, or the relay cannot read the line |
| `SERVER_BUSY` | `263`, `437` | over a rate or a limit. Nothing was done |
| `REGISTRATION_REQUIRED` | `477`, `263` | only for accounts. The command is `*` |
| `SECRET_UNAVAILABLE` | `403` | the channel does not exist or is hidden |
| `E2EE_REQUIRED` | `403` | the channel is encrypted ([9](#9-names-of-encrypted-channels)) |
| `BAD_STATE` | `482` | not possible now, such as taking the last owner from a registered channel |
| `UNSAFE_CTCP` | `404` | a `DCC` request ([8.3](#83-messages)) |
| `NETWORK_UNAVAILABLE` | `263` | nothing was done ([10.2](#102-when-an-answer-is-missing)) |
| `UNAVAILABLE` | `NOTICE` | not known what was done ([10.2](#102-when-an-answer-is-missing)) |
| `QUERY_EXPIRED` | `263` | the rest of a long answer is lost. The client asks again |
| `UPDATED`, `SETTINGS`, `NICKNAME`, `CONTACT` | | a `NOTE` ([8.6](#86-acct), [8.7](#87-chanctl)) |
| `SESSION_REPLACED` | `ERROR` | a `NOTE` ([12.3](#123-a-replaced-session)) |

All other errors are always numerics ([13.3](#133-numerics)), such as `461` for too few parameters,
`417` for a line or parameter that is too long, `421` for an unknown command or a missing
capability, and `481` for a command of the relay's operators. `SECRET_UNAVAILABLE` is for `JOIN`,
`MODE`, `NAMES` and `TOPIC`; others always use `403`.

The codes `NOT_ALLOWED` and `ORIGIN_EXPIRED` are only for the link between relays.

### 10.2 When an answer is missing

- `NETWORK_UNAVAILABLE`, or `263 <command> :The network is unavailable`: the relay does not reach
  the coordinator. Nothing was done; try later.
- `UNAVAILABLE`, or `NOTICE <nickname> :<command>: The outcome of the command is not known`: the
  link broke while the command was on its way. The client looks whether it was carried out, for
  example with `NAMES`, and does not simply repeat it. If it was, the client still reads the lines
  that others read as well, such as its own `JOIN`: before this answer, or without a label when the
  link is back. The rest of the answer is lost, such as the names of the members, and the client
  asks for it.

If the connection to the relay breaks, the same is true for the last commands. The client connects
again, and waits longer after each failure, for a time with a random part. It logs in, joins its
channels and reads what it missed from the history, if there is one. Before it sends a message
again, it looks there for it, because the relay does not recognise repeated ones. A device can take
its nickname from the old session at once. Others may have to wait until that has ended.

### 10.3 The relays of a network

An edge answers like the coordinator, apart from this:

- `LUSERS` and the welcome do not tell how many users and channels there are, only `251` and `255`
  come.
- Without a link to the coordinator nobody can register or log in. The sessions stay, but the answer
  to almost every command is `NETWORK_UNAVAILABLE`. `PING`, the commands of section 8.5 and `MODE
  <own nickname>` still work. If somebody leaves then, others read `connection closed`.
- If the link is away for more than 120 seconds, the coordinator ends the sessions of the edge, and
  others read `connection closed`. The clients stay connected to the edge, but still hear only
  `NETWORK_UNAVAILABLE`. After that time a client connects again, if it can to another relay.
- If an edge has missed too many changes, it gets a new copy of the state when the link is back. Its
  clients then get the last line in the table of section 12.1, and connect again.
- What `MONITOR` reports about a change that the client itself has made comes before the answer to
  its command, and not after it.
- The coordinator does not store the lists of `MONITOR`. When it has started again, those of the
  clients of its edges are empty, and nobody tells the clients.

## 11. History

A relay can keep the messages of channels for some time. The operator turns this on for the network
(`history_enabled`), and the owner of a channel for the channel, with `CHANCTL HISTORY`. This is
possible for registered channels that are not hidden. The relay keeps `PRIVMSG` and `NOTICE`. It
keeps no `TAGMSG`, no direct messages and nothing of encrypted conversations.

A member with the capability `draft/chathistory` reads the history:

```text
CHATHISTORY LATEST <channel> *|<reference> <count>
CHATHISTORY BEFORE|AFTER|AROUND <channel> <reference> <count>
CHATHISTORY BETWEEN <channel> <reference> <reference> <count>
```

A reference is `msgid=<ID>` or `timestamp=2026-12-25T08:58:08.093Z`, always with milliseconds. The
count is 1 to 100. `LATEST` returns the newest messages, with a reference only those after it.
`BEFORE` and `AFTER` return the nearest ones before or after the reference, and `AROUND` that one
and the nearest on both sides. `BETWEEN` returns those that lie between the two references, without
these two, and begins next to the first. Several messages can have the same time, so a client that
reads page after page uses the ID.

The messages come in a batch `chathistory`, always from the oldest to the newest, with the ID, the
time, the mask, the public label and the client-only tags that they had. The batch is empty if there
is nothing or the relay does not know the ID. `BAD_STATE` means that the channel has no history, or
that an operator has closed the channel. [Section 14.2](#142-history) has an example.

- The time counts from the arrival of a message. A new setting holds only for new messages. In a
  channel with a history no message has an earlier time than the one before it.
- An owner who turns the history off ends reading and keeping. The messages stay until their time is
  over, and can be read again if it is turned on before that. An operator can delete them.
- A channel keeps up to 65,536 messages, and all channels together 262,144. The [operator
  guide](operator-guide.md#message-history) has the other limits. A message for which there is no
  room is refused as busy and not delivered.
- If the client leaves the channel while it reads, if something else changes the history, or if the
  client reads too slowly ([4.5](#45-too-much-at-once)), the batch ends with `QUERY_EXPIRED`
  ([10.1](#101-errors-and-notes)).

## 12. The end of a session

### 12.1 ERROR

The relay says why it ends a connection, and then closes it. The lines for faults are in [section
4.3](#43-faults), and those before the welcome in [section 5](#5-registration).

| Last line | Reason |
| --- | --- |
| `ERROR :<reason of QUIT>` or `ERROR :Client Quit` | the client has sent `QUIT` |
| `ERROR :Ping timeout` | the client did not answer ([12.2](#122-ping-and-pong)) |
| `ERROR :connection closed` | a new password or root key, a removed device, or as said below |
| `ERROR :connection replaced` | the device has a new session ([12.3](#123-a-replaced-session)) |
| `ERROR :account deleted` | the account was deleted |
| `ERROR :removed by operator` | an operator has ended the session or suspended the account |
| `ERROR :Server shutting down` | the relay stops |
| `ERROR :Closing connection: too much data is waiting` | a slow client, or no memory left |
| `ERROR :Network state resynchronization required; reconnect` | a lost link (section 10.3) |

A client that has nothing more to say can close its side of the connection, with or without `QUIT`
before it. The relay still carries out all its lines and sends the answers, except for `CONV`
([8.8](#88-conv)), and then its last line: that of the `QUIT`, or `ERROR :connection closed`. A
WebSocket can be closed only as a whole, so what the relay has not sent by then is lost.

A connection can also end without `ERROR`. A client can connect again, unless its session was
replaced. People in common channels get `:<mask> QUIT :<reason>`. If the client gave none with its
`QUIT`, it is `Client Quit`. For a deleted account it is `account deleted`, and in all other cases
`connection closed`.

### 12.2 PING and PONG

When 120 seconds have passed without a line from the client, the relay sends `PING :<token>`. The
client must send `PONG :<token>` with the same token within 30 seconds. No other command counts as
an answer, but a `CONV` line does. The relay takes this `PONG` at once, before lines that still
wait. As long as lines of the client wait, it needs no `PONG`: that can be behind lines that the
relay has not read yet. Nor does it need one as long as lines for it wait, because the `PING` can be
among them. A client can test the connection with its own `PING`.

### 12.3 A replaced session

When a device gets a new session, the older one receives `NOTE * SESSION_REPLACED :connection
replaced` as its last line, or without `standard-replies` `ERROR :connection replaced`. The client
must not connect again by itself, because the two would replace each other for ever. It tells the
person.

## 13. Registries

### 13.1 Capabilities

| Capability | What it changes |
| --- | --- |
| `sasl` | the client can log in ([6](#6-logins)). The value has the mechanisms |
| `standard-replies` | `FAIL` and `NOTE` instead of some numerics ([10.1](#101-errors-and-notes)) |
| `labeled-response` | labels ([4.6](#46-labels-and-batches)). Needs `batch` |
| `batch` | nothing alone; others need it |
| `message-tags` | client-only tags and `TAGMSG` arrive |
| `message-ids`, `server-time`, `account-tag` | the tags `msgid`, `time` and `account` |
| `echo-message` | the client's own messages come back to it |
| `extended-join` | `JOIN` lines have the public label and the real name |
| `userhost-in-names` | `353` has masks instead of nicknames |
| `account-notify`, `away-notify`, `setname` | `ACCOUNT`, `AWAY` and `SETNAME` lines arrive |
| `invite-notify` | operators of a channel get its `INVITE` lines |
| `draft/chathistory` | `CHATHISTORY`. Needs `batch`, `server-time` and `message-ids` |
| `agenc.ag/account-controls`, `agenc.ag/channel-controls` | `ACCT`, `CHANCTL`. The value is `v1` |
| `agenc.ag/e2ee` | `CONV`. The value is `1` |
| `cap-notify`, `multi-prefix`, `utf8only`, `agenc.ag/privacy`, `sts` | nothing |

The last ones only tell something about the relay. `cap-notify` is on after `CAP LS 302`, but the
offer never changes. With `multi-prefix` a member would have several signs, but there is only one
role. `utf8only` says that all lines are UTF-8. `agenc.ag/privacy=v1` stands for sections 7.2 and
7.3. `sts=duration=31536000` asks for TLS on every connection; onion connections do not get it.

### 13.2 Lines of the relay

Apart from numerics a relay sends `ACCOUNT` (8.6), `ACK` and `BATCH` (4.6), `AUTHENTICATE` (6.1),
`AWAY`, `NICK` and `SETNAME` (8.1), `CAP` (5.2), `CONV` (8.8), `ERROR` and `QUIT` (12.1), `FAIL` and
`NOTE` (10.1), `INVITE`, `JOIN`, `KICK`, `MODE`, `PART` and `TOPIC` (8.2), `NOTICE`, `PRIVMSG` and
`TAGMSG` (8.3), and `PING` and `PONG` (12.2).

### 13.3 Numerics

| Numeric | Parameters | Meaning |
| --- | --- | --- |
| `001`, `002`, `003` | | greetings |
| `004` | `<relay> <program> <user modes> <channel modes>` | who the relay is |
| `005` | `<NAME>[=<value>] …` | limits ([7.6](#76-isupport)) |
| `221` | `<modes>` | modes of the client |
| `251`, `255`, `266` | | how many users there are, only as a text |
| `254` | `<number>` | the number of channels |
| `263` | `<command>` | busy |
| `301` | `<nickname> :<text>` | is away |
| `302` | `:<nickname>=+<user>@<host> …` | `USERHOST`; `-` instead of `+` if away |
| `303` | `:<nickname> …` | `ISON`: these are there |
| `305`, `306` | | back, away |
| `311`, `314` | `<nickname> <user> <host> * :<text>` | `WHOIS`: real name. `WHOWAS`: label or `*` |
| `312` | `<nickname> <relay> :<text>` | `WHOWAS`: when the nickname changed, in Unix seconds |
| `315`, `318`, `369` | `<nickname or channel>` | the end of `WHO`, `WHOIS`, `WHOWAS` |
| `319` | `<nickname> :<sign><channel> …` | channels that the client can see |
| `321`, `323` | | the beginning and the end of `LIST` |
| `322` | `<channel> <members> :<topic>` | an entry of `LIST` |
| `324` | `<channel> <modes> [<values>]` | modes of the channel |
| `329` | `<channel> <time>` | when it was made, in Unix seconds |
| `331`, `332` | `<channel>`, `<channel> :<topic>` | no topic, the topic |
| `333` | `<channel> <nickname> <time>` | who set the topic (8.2), and when |
| `341` | `<nickname> <channel>` | the person is invited |
| `346`, `348` | `<channel> <mask>` | an entry of `I`, of `e` |
| `347`, `349`, `368` | `<channel>` | the end of `I`, `e`, `b` |
| `352` | see below | `WHO` |
| `353` | `=\|*\|@ <channel> :[<sign>]<nickname> …` | members; `*` with mode `p`, `@` with `s` |
| `366` | `<channel or *>` | the end of the members |
| `367` | `<channel> <mask> <relay> <time>` | an entry of `b` |
| `371`, `374` | `:<text>` | a line of information, the end |
| `375`, `372`, `376`, `422` | `:<text>` | message of the day: beginning, a line, end; none |
| `391` | `<relay> :<time>` | the time in Unix seconds |
| `401`, `406` | `<nickname>` | nobody whom the client can see; nothing for `WHOWAS` |
| `403`, `442` | `<channel>` | does not exist or is hidden; the client is not in it |
| `404` | `<channel or nickname>` | the message is not delivered |
| `405`, `471`, `473`, `474`, `475` | `<channel>` | cannot join ([8.2](#82-channels)) |
| `417`, `431` | | too long; the nickname is missing |
| `421`, `461` | `<command>` | unknown or needs a capability; wrong parameters |
| `432`, `433` | `<nickname>` | malformed; not free |
| `437` | `<channel>` | cannot join now, but later ([8.2](#82-channels)) |
| `441`, `443` | `<nickname> <channel>` | not in the channel; already in it |
| `451`, `462` | | not possible before the registration; not possible any more |
| `464` | | the access token is wrong or missing |
| `472`, `501` | `472`: `<letter>` | unknown mode of a channel; of a person |
| `477`, `481` | `477`: `<target>` | only with an account; not allowed |
| `482` | `<channel>` | the role of the client does not allow it |
| `502` | | the modes of somebody else |
| `730`, `731`, `732` | `:<nickname>` | there; not there; on the list |
| `733`, `734` | `734`: `100 <nicknames>` | the end of the list; it has no room for these |
| `900` | `<mask> <label or *>` | logged in |
| `903`, `904`, `905`, `906`, `907`, `908` | `908`: `<mechanisms>` | [6.1](#61-the-exchange) |

`352` is `<channel or *> <user> <host> <relay> <nickname> <H or G>[<sign>] :0 <real name>`, with `G`
for away.

## 14. Examples

### 14.1 A guest

The relay keeps a history here. Long lines are cut or continued on the next line.

```text
C: CAP LS 302
S: :chat.example CAP * LS * :account-notify account-tag away-notify batch cap-notify …
S: :chat.example CAP * LS :agenc.ag/channel-controls=v1 agenc.ag/e2ee=1 sts=duration=31536000 …
C: CAP REQ :batch labeled-response message-tags message-ids server-time standard-replies …
S: :chat.example CAP * ACK :batch labeled-response message-tags message-ids server-time …
C: NICK alice
C: USER alice 0 * :Alice Example
C: CAP END
S: :chat.example 001 alice :Welcome to Example
S: :chat.example 002 alice :Your host is chat.example
S: :chat.example 003 alice :The start time is not published by this server
S: :chat.example 004 alice chat.example arcd i Iabehiklmnopqstv
S: :chat.example 005 alice AWAYLEN=256 CASEMAPPING=ascii CHANNELLEN=64 CHANTYPES=#
     CHANMODES=beI,,kl,imnpst EXCEPTS=e INVEX=I KICKLEN=256 MAXLIST=b:100,e:100,I:100 MODES=6 …
S: :chat.example 005 alice MONITOR=100 NICKLEN=32 PREFIX=(qaohv)~&@%+ SAFELIST TARGMAX=PRIVMSG:4,
     NOTICE:4,TAGMSG:1,JOIN:20,PART:20 TOPICLEN=1024 UTF8ONLY EXTBAN=$,auncq LISTBUCKETS=1,2,5,…
S: :chat.example 005 alice NETWORK=Example AGENCNET=0ifkKIM4DVhNR6m1vtQR8srVFwnlmdQ1vaAY55dFBRc …
S: :chat.example 005 alice CHATHISTORY=100 MSGREFTYPES=msgid,timestamp :are supported by this server
S: :chat.example 251 alice :There are 1 users on this network
S: :chat.example 254 alice 0 :channels formed
S: :chat.example 255 alice :Local counts are not published by this server
S: :chat.example 266 alice :Current global users: 1
S: :chat.example 375 alice :Message of the day
S: :chat.example 372 alice :Welcome to the example network.
S: :chat.example 376 alice :End of MOTD
C: @label=1 JOIN #garden
S: @label=1 :chat.example BATCH +r6 labeled-response
S: @batch=r6 :alice!u-mlb232uzni@h-4xxdz45ncat7mp3r.invalid JOIN #garden
S: @batch=r6 :chat.example 331 alice #garden :No topic is set
S: @batch=r6 :chat.example 353 alice = #garden :~alice
S: @batch=r6 :chat.example 366 alice #garden :End of NAMES list
S: :chat.example BATCH -r6
C: @label=2 PRIVMSG #garden :Hello, world
S: @label=2;msgid=AIlWQlMalWiBOYBYwZm1fQ;time=2026-12-25T08:52:27.340Z
     :alice!u-mlb232uzni@h-4xxdz45ncat7mp3r.invalid PRIVMSG #garden :Hello, world
C: @label=3 PING :abc
S: @label=3 :chat.example PONG :abc
C: @label=4 PONG :abc
S: @label=4 :chat.example ACK
C: @label=5 QUIT :Good night
S: @label=5 :chat.example ERROR :Good night
```

### 14.2 History

```text
C: @label=h1 CHATHISTORY LATEST #garden * 10
S: @label=h1 :chat.example BATCH +r38 chathistory #garden
S: @batch=r38;msgid=F5CafdFA9LVjEE0Wx4eErw;time=2026-12-25T08:58:08.093Z
     :jonas!u-fbrhxw2deh@h-4hmjv2nzgyvb2mwm.invalid PRIVMSG #garden :Good morning
S: @account=maria.example;batch=r38;msgid=_FTjVtbfvr4O7ETqmOhzMA;time=2026-12-25T08:58:08.761Z
     :maria!u-4c6o6gbhfi@h-xk2cvuvtsghfdmfx.invalid NOTICE #garden :Water the plants
S: :chat.example BATCH -r38
```
