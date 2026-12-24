# WebSocket and message history

Both services are off until the configuration enables them.

## WebSocket listener

A browser endpoint is a public TLS listener with its own name and address:

```toml
[[listeners.endpoint]]
name = "browser"
enabled = true
purpose = "client_wss"
bind = "203.0.113.1:443"
max_connections = 1000
tls_certificate_file = "/etc/arcd/tls/client-chain.pem"
tls_private_key_file = "/etc/arcd/tls/client-key.pem"
allowed_origins = ["https://chat.example"]
allow_missing_origin = false
```

The listener uses TLS 1.3 with ALPN `http/1.1` and staples an OCSP response when the configuration requires one.
WebSocket clients count against the same per-address and global limits as other clients.

Browsers connect to `wss://<server>/arc` and offer `text.ircv3.net`, `binary.ircv3.net` or both; the first supported one
wins. Each message holds one IRC line without CR and LF, in UTF-8. Everything inside follows the ordinary protocol.

**Origin.** A present `Origin` must equal a configured value exactly; scheme, host, port and spelling are not
normalised. A missing one is refused unless the endpoint sets `allow_missing_origin = true`, which is meant for a separate
endpoint without browsers. A reload of the list applies to upgrades that finish afterwards, not to open connections.

**Upgrade request.** Only `GET /arc HTTP/1.1` with WebSocket version 13, one valid `Host` and a canonical 16-byte key is
accepted. Cookies, HTTP authentication, bodies, transfer codings, folded or repeated singleton fields and a second
buffered request are refused. Extension offers are ignored. Errors carry a fixed text and never repeat the request.

| Limit | Value |
| --- | --- |
| Request line | 2,048 bytes |
| Field line | 4,096 bytes |
| Fields | 64, together 16,384 bytes |
| Time to upgrade, from the end of the TLS handshake | 5 seconds |
| Time to register, from the same moment | 30 seconds |
| Message | 8,701 bytes, then close code 1009 |

Reserved bits, including compressed frames, close with 1002 and invalid UTF-8 closes with 1007.

## Message history

Set this on the coordinator and on every edge that answers history queries, then restart:

```toml
[privacy]
history_enabled = true
history_default = "24h"
```

`history_default` is `1h`, `24h` or `7d` and applies to channels that turn history on without naming a period. The
service changes no channel by itself. The owner of a registered global channel decides:

```irc
CHANCTL REGISTER #channel
CHANCTL HISTORY #channel ON
CHANCTL HISTORY #channel 1H
CHANCTL HISTORY #channel OFF
```

`24H` and `7D` work as well. Only `PRIVMSG` and `NOTICE` to the whole channel are kept, and only while the channel is
registered, listed and not quarantined. Direct messages, local `&` channels, secret channels, messages to a status
prefix, `TAGMSG` and encrypted conversations are never kept. A message keeps its sender, ID, time, client tags and
expiry. A new period applies to later messages, and `OFF` stops capture and delivery without touching older messages.

Clients negotiate `draft/chathistory`. `CHATHISTORY` supports `LATEST`, `BEFORE`, `AFTER`, `BETWEEN` and `AROUND` with at
most 100 messages; `TARGETS` is not supported. Results arrive in a `chathistory` batch in channel order with their
original IDs and times. An unknown message ID as anchor gives an empty batch. Permission is checked again before
delivery, so leaving, being kicked or suspended, a policy change or a purge ends a pending read.

The coordinator stores the text in sealed records. An edge passes pages on and keeps none. A cursor works once, expires
after 60 idle seconds and ten minutes in total, and never moves to another connection.

| Limit | Value |
| --- | --- |
| Per channel | 65,536 messages and 64 MiB |
| Whole network | 262,144 messages, 4,096 channels |
| Stored text | the smaller of 1 GiB and a quarter of the configured database limit |
| Index in memory | the smaller of 256 MiB and an eighth of the shared memory pool |

A full store refuses new messages; it never drops unexpired ones. Without a trusted clock, capture, delivery and expiry
pause.

An administrator with the channels permission deletes what is kept through the signed administration endpoint:

```text
CHANNEL HISTORY PURGE <channel-instance-id> :reason
```

The confirmation token expires after 60 seconds and binds the command and the channel's revision. The first transaction
hides everything up to a cutoff at once. Deletion follows in batches of at most 1,000 rows, resumes after a crash, and
the success reply is sent only when it is done.

With `history_enabled = false` the server still checks, expires and purges stored rows but answers no queries. Turning the
service on again shows rows that have not expired.
