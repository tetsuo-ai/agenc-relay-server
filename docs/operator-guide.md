# Operator guide

How to run `arcd`, the relay. The commands here are for the installed package: the configuration is
`/etc/arcd/config.toml`, the data is in `/var/lib/arcd`, and the relay runs as the account `arcd`.
Run them as root. `arcd --help` lists all commands, and `arcd <command> --help` shows the options of
one.

[Configuration](configuration.md) explains every setting. [Architecture](architecture.md) says how
the relay works inside and who has to trust whom.

- [What the machine needs](#what-the-machine-needs)
- [Make a relay](#make-a-relay)
- [Check and start](#check-and-start)
- [Invite people](#invite-people)
- [Give commands to a running relay](#give-commands-to-a-running-relay)
- [Change the configuration](#change-the-configuration)
- [Message history](#message-history)
- [Encrypted chats](#encrypted-chats)
- [Join relays to a network](#join-relays-to-a-network)
- [Back up and restore](#back-up-and-restore)
- [The check of the whole database](#the-check-of-the-whole-database)
- [Replace keys](#replace-keys)
- [Read the log](#read-the-log)
- [Figures](#figures)
- [After a break-in](#after-a-break-in)

## What the machine needs

The relay runs on Linux. It was tried on Ubuntu 24.04 with a 64-bit x86 processor.

- **Memory.** Without clients the relay takes about 35 MB, and up to 90 MB while it starts. Every
  client that is connected takes about 40 KB more. `memory_budget_bytes` in `[server]` is not what
  the relay takes at the start, but the most that it uses for connections, logins, encrypted chats
  and the storage together. The default of 6 GiB is for a machine with 8 GiB or more. On a smaller
  one lower it: 1 GiB is enough for about 5,000 clients at the same time, and 2 GiB for 20,000. With
  512 MiB the relay starts only if you also set `crypto_worker_threads` to 1.
- **Processor.** One thread at a time works on the chat, so a few fast processors do more than many
  slow ones. On an AMD Threadripper PRO 9975WX with an SSD, 240 people in groups of five wrote 4,000
  encrypted messages in a second, which kept three quarters of one processor busy. A message was
  with the others after 2 ms, and only one of a hundred took longer than 5 ms.
- **Disk.** A local disk with ext4 or XFS; tmpfs works too, for tests. A new relay takes less than
  1 MB of it. The relay [leaves a part of the disk free](#the-disk-and-the-database), and every
  backup takes as much room as the stored data. Whatever has to last is on the disk before anybody
  hears that it is done, so a disk that writes quickly, such as an SSD, makes the relay faster.
- **Network.** One TCP port for clients. With the profile `onion` none has to be open, because Tor
  connects from the machine itself. An edge has to reach the port of its coordinator.
- **Clock.** Let the system keep it right, for example with `systemd-timesyncd`. The relay trusts
  the clock that it finds when it starts, and writes this time on every message.

## Make a relay

Install the program, the account and the service as [deploy/README.md](../deploy/README.md) says.
Then:

```sh
arcd init --config /etc/arcd/config.toml --profile public \
  --listen 192.0.2.7:6697 --server-name chat.example --display-name Example
```

This makes all keys, the database, the configuration, and the key of the operator in
`/var/lib/arcd-operator/operator-signing.key`. It never replaces anything: where a relay is already,
it stops. At the end it prints what is left to do, in order.

| Profile | Clients connect |
| --- | --- |
| `public` | to the address of `--listen` |
| `onion` | through Tor, without `--listen` |
| `dual` | both ways |

`--listen` takes one address of this machine, not a wildcard such as `0.0.0.0`. If clients use
another name or port than the one the relay listens at, change `dns_name` and `dns_port` in
`[network]`.

Without a domain leave out `--server-name`; the relay is then known by its IPv4 address. Clients can
recognise such a relay only by the hash of its TLS key, so keep the line `dns_tls_spki_sha256` that
`init` writes into `[network]`. An IPv6 address cannot be the name of a relay: to listen at one,
give a `--server-name`.

If `init` fails with the exit code 3, something of the new relay is left. The message says what to
remove before you run it again. If `init` was killed, look yourself. It writes the configuration
last, so without that file there is no relay yet. Then remove `keys`, `trust`, `state` and `backups`
in the data directory, the operator's key, and everything with a name that begins with
`.arcd-init-`: it can lie in the data directory and beside the configuration and the operator's key.

Keep copies of `/etc/arcd`, `/var/lib/arcd/keys`, `/var/lib/arcd/trust` and the operator's key at a
safe place, apart from the backups. A backup holds the database only, and without the keys nobody
can open it.

### A relay to try out

A relay also runs without root and without the service, with all of its files in one directory:

```sh
mkdir -m 0700 ~/relay ~/relay/data ~/relay/operator
mkdir -m 0750 ~/relay/run
arcd init --config ~/relay/config.toml --profile public --listen 127.0.0.1:6697 \
  --data-dir ~/relay/data --runtime-dir ~/relay/run \
  --operator-signing-key-file ~/relay/operator/operator-signing.key
arcd serve --config ~/relay/config.toml
```

Only programs on the same machine can connect to this address. `init` prints how to invite somebody
and how to give commands to this relay. Its `check-config` ends with 2, because the protections of
the service are absent.

Every relay on a machine needs its own address and its own directories. One does not start if
another program listens at its address or at one of its sockets.

### An onion service

`init` prints the lines for the `torrc`; they are in `deploy/tor/arcd.torrc.snippet` as well. Tor
also needs the right to connect to the relay, and [deploy/README.md](../deploy/README.md#tor) says
how it gets it. When Tor has started, the address is in `/var/lib/tor/arcd/hostname`. Write it into
`onion_address` in `[network]`, and remove the comment signs of the three `onion_` lines there.
Until then a relay with the profile `dual` tells people its direct address only, and one with the
profile `onion` cannot make an invitation.

`/var/lib/tor/arcd` also holds the key of this address. Keep a copy of it with the others: without
this key nobody can use the address again.

### A certificate from an authority

A relay makes its own certificate. Clients recognise it by the hash of its key, which is part of
every invitation, so no authority is needed. For other clients, such as browsers, a relay with a
domain can use a certificate that they accept:

1. Copy the private key to `/var/lib/arcd/keys`, with mode 0600 and the owner `arcd`, and the whole
   chain in PEM format to `/etc/arcd`, where `arcd` can read it but only root can write it. The
   relay refuses links such as those in `/etc/letsencrypt/live`. In the listener `public-tls` let
   `tls_private_key_file` name the key, and add `tls_certificate_file` with the chain.
2. Remove `dns_tls_spki_sha256` in `[network]`. Clients now trust the authority and the name.
3. Start the relay again and give everybody the new text of `arcd print-onboarding`.

To renew it, replace both files and send `REHASH`.

### A listener for browsers

A web page reaches the relay only through WebSocket, and that needs a listener of its own with a
certificate from an authority, because a browser accepts no other. The listener `public-tls` can
keep the relay's own certificate: `dns_tls_spki_sha256` does not count for a listener that has
`tls_certificate_file`. Copy the key and the chain as described above, and add this to the
configuration:

```toml
[[listeners.endpoint]]
name = "browser"
enabled = true
purpose = "client_wss"
bind = "192.0.2.7:8443"
max_connections = 1000
tls_private_key_file = "/var/lib/arcd/keys/web.key"
tls_certificate_file = "/etc/arcd/web-chain.pem"
allowed_origins = ["https://chat.example"]
```

- The page connects to `wss://chat.example:8443/arc`. `arcd print-onboarding` does not print this
  address, so the page has to know it.
- The usual port 443 is possible too, if no web server uses it at this address.
- `allowed_origins` names the web sites whose pages may connect. Write each one exactly as a browser
  sends it: `https`, the name, and the port only if it is not 443. A `REHASH` is enough to change
  the list.
- The relay refuses a request with a cookie. A browser sends the cookies of a host to all its ports,
  so the relay needs a host name for which no web site sets cookies.
- A program that is not a browser usually sends no origin and is then refused. To let such programs
  in, give them another listener of this kind with `allow_missing_origin = true`.

If the relay refuses a page, its log has a line with `event=connection_refused`,
`purpose=client_wss` and `error=admission_refused`. Then the origin is not in the list, the path is
not `/arc`, the browser has sent a cookie, or the page does not ask for one of the two
[subprotocols](client-protocol.md#33-websocket).

## Check and start

```sh
arcd check-config --config /etc/arcd/config.toml --service-user arcd
systemctl enable --now arcd
```

`check-config` reads the configuration, every file that it names, and the database. It changes
nothing, and it needs a stopped relay. Every mistake is printed with the name of its setting. It
checks in steps and ends at the first one with a mistake, so run it again after each correction.
When all is right, it prints a line for each protection of the operating system:

```
control=secret-locking state=present
```

| Exit code | Meaning |
| --- | --- |
| 0 | the relay can start |
| 1 | the relay would not start |
| 2 | it would start, but a protection is `absent` |

`unknown` means that a process cannot see for itself whether the protection is there. Outside the
service some are always absent. The service runs the same check before every start, and starts the
relay only with 0. Some faults show only at the start itself, for example an address that another
program uses or that this machine does not have. Then `journalctl -u arcd` says why.

Only a program with the capability `CAP_NET_BIND_SERVICE` may open a port below 1024. The service
has this capability and no other. If root runs `check-config`, it names the listeners that need the
capability. If an account without it runs the check, such a listener is a mistake.

If the relay was killed or the power has failed, its database was not closed. What the relay has
confirmed is stored, and the next start repairs the database by itself. `check-config` cannot look
into such a database. It checks everything else and prints first:

```
the database was not closed: the next start repairs it
```

The relay refuses files that belong to somebody else. That is why root names its account with
`--service-user arcd` to the commands that read its keys: `check-config`, `identity` and
`account-invite create`. The commands `arcd storage ...` write files for the relay and refuse root;
run them as `runuser -u arcd -- arcd storage ...`.

Without the service start the relay with `arcd serve --config <file>`. Every connection is an open
file. The relay does not start if the process may open fewer files than the listeners accept
connections with their `max_connections`. It keeps its keys out of the swap space only if it may
lock all of its memory (`secret-locking`, and `ulimit -l` in a shell).

### Stop the relay

`systemctl stop arcd` stops the relay in order: it lets nobody in any more, finishes what it has
begun, tells its clients, and closes the database. The command `DIE` does the same. After the
command `RESTART` the service starts the relay again. To change to a new version of the program,
replace `/usr/bin/arcd` and give this command. The four `_seconds` settings in `[server]` say how
long a stop may take, 40 seconds with the defaults. Without the service, SIGTERM or SIGINT stops the
relay. A second one cuts the stop short, and the next start may then have to repair the database. It
also has to if the disk was too full to close the database.

`arcd` ends with one of these exit codes:

| Exit code | Meaning |
| --- | --- |
| 0 | the command has succeeded, or the relay was stopped in order |
| 1 | the command was refused or failed, or the relay did not start, go on or stop as it has to |
| 2 | only `check-config`: a protection is absent |
| 3 | something went wrong, but all or a part of the work is done, or nobody can tell |
| 70 | the relay has crashed, or did not end within `stop_seconds` |
| 75 | an operator gave the command `RESTART` |

With every code but 0 there is a text that says why, or the event `crash` if the relay has crashed.
After 3 the text also says how to go on. `init`, `storage restore` and the two commands for the
[login index key](#the-key-of-the-login-index) end with 3 if the disk has failed in the middle, and
`arcd admin` if the connection has ended before the answer: then the [audit log](#the-audit-log)
tells whether the relay has carried out the command. All of them also end with 3 if everything is
done, but their output cannot be written.

The service starts the relay again after every code but 0, but gives up after five starts within ten
seconds. Then remove the cause and use `systemctl start arcd`.

## Invite people

```sh
arcd account-invite create --config /etc/arcd/config.toml --service-user arcd --expires-in 7d
```

prints a text with which one person can create one account. It contains everything that the client
has to know of the relay. Whoever uses it first gets the account, so send it on a way that you
trust. `--expires-in` takes values such as `90m`, `12h` or `7d`, at most `30d`.

`registration` in `[accounts]` decides who can create an account: `invite`, `open` for everybody, or
`closed`. For guests, for an open relay and for people who have an account, print the text without
an invitation:

```sh
arcd print-onboarding --config /etc/arcd/config.toml
```

It is no secret. But clients recognise the relay by the keys in it, so nobody may change it on its
way.

The relay does not know any password, and an operator cannot set a new one. Somebody who has
forgotten the password can still log in with a device of the account, or bring the account back with
a backup of its root key. Whoever has neither needs a new account.

## Give commands to a running relay

```sh
arcd admin --config /etc/arcd/config.toml \
  --key-file /var/lib/arcd-operator/operator-signing.key INFO
```

connects to `/run/arcd/admin.sock`. The relay looks at the user ID of the caller and at the signing
key. It answers in readable lines, and `arcd admin` ends with 0 only if the relay did what it was
told. The other examples here write `arcd admin ...` for this.

| Command | Permission | What it does |
| --- | --- | --- |
| `PING`, `VERSION`, `TIME` | | shows that the relay is there |
| `INFO`, `MOTD` | | whether it works; its message of the day |
| `LINKS` | | the links to other relays |
| `STATS <group>` | `observe` | [figures](#figures) |
| `SHOW USER <nickname>` | `observe` | the ID and the state of a user |
| `SHOW ACCOUNT <account>` | `observe` | the state of an account |
| `SHOW CHANNEL <channel>` | `observe` | the ID and the state of a channel |
| `REHASH <reason>` | `configure` | reads the configuration again |
| `KILL <user> <reason>` | `sessions` | ends a session |
| `ACCOUNT SUSPEND <account> <seconds> <reason>` | `accounts` | locks an account |
| `ACCOUNT RESTORE <account> <reason>` | `accounts` | unlocks it before the time is over |
| `CHANNEL QUARANTINE <channel> <reason>` | `channels` | closes a plain channel, see below |
| `CHANNEL HISTORY PURGE <channel> <reason>` | `channels` | clears its [history](#message-history) |
| `CHANNEL CLOSE <name> <reason>` | `channels` | ends an [encrypted channel](#encrypted-chats) |
| `CONNECT <server> <reason>` | `federation` | makes a link again |
| `SQUIT <server> <reason>` | `federation` | ends a [link](#end-a-link-or-take-an-edge-out) |
| `PEER QUARANTINE <server> <reason>` | `federation` | locks an edge out |
| `PEER RESTORE <server> <reason>` | `federation` | lets it in again |
| `BACKUP CREATE <reason>` | `backup` | writes a [backup](#back-up-and-restore) |
| `AUDIT EXPORT <first> <last>` | `audit` | shows the [audit log](#the-audit-log) |
| `RESTART <reason>`, `DIE <reason>` | `process` | restarts or stops the relay |

The relay asks before `DIE`, `RESTART`, `PEER QUARANTINE`, `PEER RESTORE`, `CHANNEL HISTORY PURGE`,
`CHANNEL CLOSE` and a suspension of more than 30 days. Answer `yes`, or give `--yes` in a script.
Options such as `--yes` stand before the command.

`CHANNEL QUARANTINE` works only on a registered channel. Afterwards nobody can write there or read
its history, and no command opens it again. An owner of the channel can still give it up with
`CHANCTL UNREGISTER`. As soon as everybody has left it, its name is free for a new channel.

`INFO` shows `ready=1` if the relay serves its clients; an edge without its coordinator has
`ready=0`. `live=1` means that nothing in it is stuck.

`<user>`, `<account>`, `<channel>` and `<server>` are IDs. `LINKS` shows those of the other relays,
and `SHOW` all others:

```
$ arcd admin ... SHOW USER eve
user=xBlTIbhv9pWG9DQILN58Kw
nickname=eve
relay=north.example sGCbvWTF5E-m4rhi8yd_Ww
```

- `SHOW USER` finds the user of a nickname and the relay that the user is connected to. A line
  `account=` shows the account; this user is a guest and has none. If nobody uses the nickname, you
  see the account that has it reserved.
- `SHOW ACCOUNT` shows until when an account is suspended, its public label, how many devices it
  has, in how many encrypted conversations it takes part, and its sessions with their users.
- `SHOW CHANNEL` takes an ID or a name, which needs quotes in a shell: `SHOW CHANNEL '#lobby'`. You
  see whether the channel is registered, how many members it has, whether an operator has closed it
  with `CHANNEL QUARANTINE`, and for how long it keeps messages.
- An encrypted channel has no such ID, only its name. `SHOW CHANNEL` says `encrypted=yes`, how many
  accounts and devices take part, and how many entries and bytes the relay still keeps for them. It
  cannot read the messages. `frozen=yes` means that a member has to start the channel again, for
  example because a backup was restored.

There are no network addresses and no login names in these answers. The relay stores neither, only a
keyed hash of a login name.

In a network the coordinator is the place for these commands. An edge knows only the users that are
connected to it.

If the relay does not carry out a command, `arcd admin` prints the reason with one of these words:

- `PRIVILEGES`: the operator does not have the permission.
- `INVALID_TARGET`: there is no such user, account, channel or relay, or the command cannot be used
  on it.
- `UNAVAILABLE`: this relay cannot do it. An edge has no accounts and channels, and a single relay
  has no links.
- `AUDIT_KEY_EXPIRED` and `NO_CLOCK`: nothing can be recorded, so the relay carries out no command
  but `PING`. Replace the [audit key](#the-keys-for-backups-and-for-the-audit-log), or set the clock
  of the machine right.
- `BACKUP_KEY_EXPIRED`: replace the [backup key](#the-keys-for-backups-and-for-the-audit-log) first,
  because `arcd storage restore` would refuse the backup.
- `CONFIRMATION`: the `yes` came after more than a minute.
- `BUSY`: the relay has too much else to do, or it is about to stop. Try again.
- `STORAGE_UNAVAILABLE`: nothing can be stored, see [The disk and the
  database](#the-disk-and-the-database). After `BACKUP CREATE` it can also mean that the backup
  could not be written, and a line in front of the word says why. After `AUDIT EXPORT` it can mean
  that these events cannot be read.
- `RESTART_REQUIRED` and `INVALID_CONFIG`: only after `REHASH`, with a line for each setting that
  needs a restart or is wrong, see [Change the configuration](#change-the-configuration).
- `TOO_LARGE`: `AUDIT EXPORT` of too many events at once.

### The audit log

The relay signs what operators did and chains these events, so that none can be changed or taken out
unnoticed. `AUDIT EXPORT 0 5999` shows the events with these numbers, at most 6,000 at once:

```
event=6 time=2026-12-25T09:28:41Z operator=XAg_4Ek7UZUwvbEYdOQQOg started: REHASH :nothing new
event=7 time=2026-12-25T09:28:41Z operator=XAg_4Ek7UZUwvbEYdOQQOg succeeded: REHASH :nothing new
```

With `--records` in front of the command you get the signed events for an archive. The relay deletes
them after `audit_retention_days`, and a signed checkpoint takes their place.

The event of a command also contains the operator's own signature of the command. An auditor who has
the `public-key` of the operator, which `arcd identity --key-file` prints, can check with it that
the relay did not invent the command. `arcd` itself has no command for that check, and the
configuration contains only the fingerprint of the key. The [administration
protocol](administration-protocol.md#6-the-audit-log) describes the bytes.

Every command except `PING` leaves an event of about 7 KB, and commands such as `KILL` and
`BACKUP CREATE` leave one before and one after the action. So do not ask for `STATS` all the time:
once every ten seconds makes 60 MB of events a day. The relay also checks all events when it starts,
which takes about 0.15 seconds for 1,000 of them on a fast machine. To watch a relay, [read its
log](#read-the-log).

The audit log holds what operators did, not what they tried. If a relay refuses a command because
the operator lacks the permission, there is no event. The log of the relay then has the line
`event=admin_action severity=warning`, as it has for every command that was refused or failed.
`STATS RATES` counts these lines in `operator_commands_rejected_60s`. Neither says who it was.

### Another operator

The operator that `init` makes has every permission. For somebody else:

1. The operator makes a key and sends you the fingerprint, which is no secret:

   ```sh
   (umask 077; head -c 64 /dev/urandom > operator.key)
   arcd identity --key-file operator.key
   ```

2. Add a table to the configuration, with a user ID that no other operator has. An `operator_id`
   comes from `head -c 16 /dev/urandom | basenc --base64url | tr -d =`:

   ```toml
   [[moderation.operator]]
   operator_id = "<new ID>"
   signing_key_fingerprint = "<fingerprint>"
   local_uids = [1001]
   permissions = ["observe", "sessions"]
   enabled = true
   ```

3. Add the user ID to `allowed_uids` of the listener `admin-local`, add the account to the groups
   `arcd` and `arcd-sockets`, and restart the relay.

### From another machine

The relay takes commands over TLS if you give it a listener for that. Both sides know the key of the
other. Make a TLS key for the listener and one for the operator, each of 32 random bytes, and let
`arcd identity --key-file` print their pins:

```toml
[[listeners.endpoint]]
name = "admin-tls"
enabled = true
purpose = "admin_tls"
bind = "192.0.2.7:6698"
max_connections = 4
tls_private_key_file = "/var/lib/arcd/keys/admin-tls.key"
```

Add `tls_spki_sha256 = "<pin of the operator's TLS key>"` to the table of the operator, and restart
the relay. Then:

```sh
arcd admin --connect 192.0.2.7:6698 --tls-pin <pin of the listener> \
  --tls-key-file operator-tls.key --network-id <id> --server-id <id> \
  --key-file operator.key STATS RUNTIME
```

`arcd identity` prints the pin of the listener and both IDs on the machine of the relay.

This listener has few places, and a connection that says nothing keeps one for ten seconds. So let a
firewall keep everybody but the operators away from its port. On the machine of the relay the
listener `admin-local` works in any case.

## Change the configuration

`arcd admin ... REHASH <reason>` lets the running relay read its configuration again, and so does
`systemctl kill --signal=HUP arcd`. The comments in the file and the [tables of all
settings](configuration.md#settings) say which values it takes over. If anything else has changed,
it refuses the whole file with `RESTART_REQUIRED`, names what needs a restart, and goes on as
before.

`arcd admin` reads the file too. If the file has a mistake, it says so instead of asking the relay,
and no other command works with this file either. If a file that the configuration names is wrong,
the relay answers `INVALID_CONFIG` and names the mistakes. `arcd check-config` names them even while
the relay runs. If it only complains that the relay is running, everything is right.

SIGHUP gives no answer. A relay that is still starting reads the file again as soon as it runs. The
log has `event=reload_applied`, or `event=reload_rejected` with a `reason`. `setting` in this line
is the first setting that is to blame, if there is one:

| Reason | Meaning |
| --- | --- |
| `invalid_config` | the file, or a file that it names, has a mistake |
| `restart_required` | something has changed that needs a restart |
| `below_use` | a new limit of the storage is below what is stored |

`[limits]` in the file lists the limits with their ranges. The
[rates](configuration.md#limitsratename) are not listed there, and one of them can lock people out.
It is for the lines that a client sends before it has registered, and these are its values if the
configuration does not have it:

```toml
[limits.rate.preauth_command]
refill_tokens = 1
refill_seconds = 1
burst = 24
```

So a client may send 24 lines at once, and one more for every second that has passed. A line above
that gets the answer `263` or `SERVER_BUSY` and is not carried out. A login with its registration
takes 8 to 10 lines and has to be done within 60 seconds. With a smaller `burst` people on slow
connections, such as Tor, may not get in. The largest `burst` is 50, with 10 lines per second.

## Message history

A plain channel keeps no messages unless its owner wants that, and only if you allow it. Set this on
the coordinator, and on every edge whose users shall read old messages, and restart:

```toml
[privacy]
history_enabled = true
history_default = "24h"
```

This alone keeps nothing. The owner of a registered channel decides with a command in the client,
such as `CHANCTL HISTORY #lobby 24H`, whether the relay keeps the messages of the channel. The time
is `1H`, `24H` or `7D`. `ON` stands for the time in `history_default`, and `OFF` ends the history.
Only messages to the whole channel are kept. Direct messages, channels that `LIST` does not show,
and encrypted chats never have a history.

The messages are on the coordinator, in the database and so in the backups too. The relay deletes
each one when its time is over, not earlier. When there is no room, it refuses new messages to
channels with a history until old ones have expired; the sender reads `263` or `SERVER_BUSY`:

| Limit | Value |
| --- | --- |
| Channels with a history | 4,096 |
| Messages in one channel | 65,536 |
| Messages in all of them | 262,144 |
| Stored size of one channel | 64 MiB |
| Stored size of all | 1 GiB, or a quarter of `database_max_bytes` if that is less |

So with `24h` one channel can take 2,730 messages an hour, and all of them together 10,922. The
relay remembers in its memory where each message is. If `memory_pool_bytes` in `STATS RUNTIME` is
less than 1 GiB, there is room for fewer messages: one for each 4 KiB of it, and one channel gets at
most a quarter of them. If more are stored already, the relay does not start with so little memory;
raise `memory_budget_bytes` in `[server]`.

`SHOW CHANNEL` shows for how long a channel keeps its messages, and its ID. With this ID
`CHANNEL HISTORY PURGE` deletes all that the relay has kept, and answers when it is gone.

If the owner says `OFF`, or you turn the service off again, nobody can read the old messages, but
they stay in the database until their time is over. If the history is turned on before that, they
can be read again. `CHANNEL HISTORY PURGE` deletes them also while it is off. The messages of a
channel that has ended stay just as long, but nobody can read them again.

In a channel with a history no message has an earlier time than the one before it. If the clock of
the coordinator was set back, new messages get the time of the last one until the clock has reached
it again. If the clock was far ahead before that, `CHANNEL HISTORY PURGE` helps: it deletes the
messages with the wrong time, and the next one gets the right time.

## Encrypted chats

Clients can encrypt chats from device to device, direct ones and channels. You do not have to set up
anything. The coordinator puts the messages in order and keeps them for devices that are away; an
edge keeps nothing of them.

You cannot read these messages. You see who takes part in which chat, the names, topics and settings
of the channels, the devices of each account with their names, and the time and size of every
message. The protocol has a list of [what a relay can and cannot
do](encrypted-conversations.md#11-what-the-server-can-and-cannot-do).

The relay deletes a message when every device has fetched it. These settings in `[conversations]`
say how long it waits for devices that are away:

| Setting | Default | What happens |
| --- | --- | --- |
| `retention_days` | 30 days | an older message is deleted |
| `conversation_max_bytes` | 256 MiB | a chat above this loses its oldest messages |
| `total_max_bytes` | 40 GiB | if all chats together have more, the largest lose their oldest |

A device that was away for too long misses the deleted messages. While there is no room below
`total_max_bytes`, nobody can start a chat, and no chat can get or lose a member or a device.

Every device also leaves one-time keys at the relay, so that others can start a chat with it while
it is away. There are at most 32 of them, and one more in case they run out. Each counts 16.5 KB
towards `total_max_bytes`, whatever its size. So 1,000 devices can take half a gigabyte of it before
anybody has written a word.

The relay keeps in memory who takes part in which chat: about 5 KB for a direct chat, and 110 KB for
a channel with 254 members. All chats together may take a sixteenth of `memory_budget_bytes`, or 128
MiB if that is more. With the defaults they may take 384 MiB, which is enough for 80,000 direct
chats. When it is used up, nobody can start a chat, and no chat can get a member or a device, until
you raise `memory_budget_bytes`.

`STATS CONVERSATIONS` shows how many chats and devices there are, how much room they take, and how
many chats are *frozen*. Nobody can write in a frozen chat until one of its members has started it
again. Clients do this by themselves: in a direct chat when somebody writes, in a channel when one
of its admins is there. Chats freeze after a [restore](#back-up-and-restore), or when the disk has
damaged them.

`CHANNEL CLOSE '#name' <reason>` ends an encrypted channel for all its members and deletes what the
relay has of it. The members keep what they have on their devices. Afterwards the name is free. A
direct chat has no name, and an operator cannot close it.

## Join relays to a network

One relay of a network is the coordinator. It keeps the accounts and the channels, and every other
relay, an edge, is linked to it. While an edge does not reach the coordinator, nobody can log in
there.

1. On the coordinator print what the edge needs. The second command prints the `server-id`:

   ```sh
   arcd print-onboarding --config /etc/arcd/config.toml > coordinator.txt
   arcd identity --config /etc/arcd/config.toml --service-user arcd
   ```

2. Copy `coordinator.txt` to the machine of the edge, where only its owner may write it, and make
   the edge there:

   ```sh
   arcd init --config /etc/arcd/config.toml --profile public --listen 192.0.2.8:6697 \
     --server-name north.example --display-name Example \
     --coordinator-descriptor coordinator.txt --coordinator-server-id <server-id>
   arcd identity --config /etc/arcd/config.toml --service-user arcd
   ```

3. Stop the coordinator. In its configuration set `enabled = true` in `[federation]`, fill in the
   listener with `purpose = "federation"`, and add the `[[federation.peer]]` table that
   `arcd identity` printed on the edge.
4. Run `arcd identity` on the coordinator again. Add the table that it prints to the configuration
   of the edge, and set `enabled = true` in `[federation]` there. If the edge reaches the
   coordinator at another address than the coordinator knows, correct `endpoints`.
5. Check and start both. On the edge `arcd admin ... LINKS` shows the coordinator as `up`:

   ```
   chat.example kc1qlSTFZfmriOPIKRLUhA coordinator up
   ```

Give all relays of a network the same `display_name` in `[network]` and the same `registration` in
`[accounts]`. Nothing checks that they are the same: every relay tells its own clients what its own
configuration says, but the coordinator decides about each new account. `allow_guests` in
`[accounts]` may differ, because every relay applies its own to its own clients. Only the
coordinator makes invitations; the users of an edge get the text that `arcd print-onboarding` prints
there.

Relays know each other by their keys. A table that `arcd identity` printed holds until the keys of
the relay change. After a restore nothing has to be changed on the other relays: the edges get
everything anew, and their clients have to connect again.

Let only your edges reach the port of the federation listener, if you know from which addresses they
come. This listener takes at most 64 connections, and one that says nothing keeps its place for ten
seconds. A single address gets only eight such places, but strangers with many addresses can keep an
edge out for a while.

Install a new version of `arcd` on all relays of a network at the same time. Relays that speak
different versions of their protocol refuse the link.

### What an edge keeps

An edge has keys, operators and an audit log of its own. It keeps no accounts, no passwords, no
messages and no history. It knows the users that are connected to it, the channels that they are in,
and what they may see of others. Whoever runs an edge can read the plain chats of its users, so give
that task only to people whom you trust with them.

An edge that is lost needs no backup: make a new one, and put its table in the place of the old one.
The database of an edge belongs to one coordinator. If another relay is to be the coordinator, make
the edges anew.

Never let two copies of one relay run at the same time. They have the same keys, so the coordinator
takes one of them and refuses the other, and which one it takes can change at any moment.

### When the link is down

`LINKS` then shows `down`, `INFO` on the edge shows `ready=0`, and the log has
`event=federation_link_closed` with [the reason](#links-to-other-relays). The edge tries again by
itself and never pauses for more than a minute. Its users stay connected, but what they write is
refused, and nobody can come in, neither as a guest nor with a login. If the link is back within two
minutes, all go on as before. An edge that does not reach the coordinator for two minutes loses its
users: they leave their channels, and their connections end when the edge is back. The coordinator
counts this time only while it runs. After a restart of the coordinator every edge has two minutes
again.

### End a link, or take an edge out

- `SQUIT` on the edge ends its link until somebody gives the command `CONNECT` there or restarts the
  edge. On the coordinator it helps little, because the edge soon connects again.
- To take an edge out of the network, delete its `[[federation.peer]]` table on the coordinator or
  set `enabled = false` there, and restart the coordinator. A `REHASH` is not enough. After the
  restart the users of the edge are gone from all channels.
- `PEER QUARANTINE` on the coordinator is for an edge that somebody has broken into. It ends the
  link and the sessions of everybody on the edge at once. Neither a restart nor a change of the
  configuration lets this edge in again, and a restore only if the backup is older than the command.
  Meanwhile `LINKS` shows the edge as `quarantined`, and `STATS FEDERATION` counts it in
  `quarantined_peers`. As long as the edge runs, it tries again, in the end about once a minute. The
  log of the coordinator then has `event=federation_link_failed reason=refused` each time, and that
  of the edge the same with `peer_closed`.
- `PEER RESTORE` on the coordinator lets the edge in again. The edge comes back at its next attempt,
  or at once after `CONNECT` on the edge, and its users have to connect again. Do this only if
  nobody else can have the keys of the edge. Otherwise make a new edge on the machine with
  `arcd init`, and put its table in the place of the old one.

### A link through Tor

An edge can reach the coordinator through Tor. Let an onion service on the machine of the
coordinator forward to the address of its federation listener. On the edge write the onion address
as `endpoints = ["onion:<address>.onion:<port>"]` into the table of the coordinator, and the SOCKS
port of Tor into `[federation]`, for example `tor_socks_endpoint = "127.0.0.1:9050"`. The edge does
not try a direct connection instead.

For the coordinator everybody who comes through the onion service has the same address. So whoever
knows the onion address can take the eight places that a single address gets, and keep your edges
out. Give each edge a key for the onion service, and nobody else can reach it. The manual of Tor
describes this under "Client authorization".

## Back up and restore

```sh
arcd admin --config /etc/arcd/config.toml \
  --key-file /var/lib/arcd-operator/operator-signing.key BACKUP CREATE nightly
```

prints the name of a new file in `/var/lib/arcd/backups`. It is encrypted with the storage master
key and signed with the backup key. Copy it to another machine. It does not hold the configuration
and the keys. The relay never deletes a backup, so delete the old ones yourself. It makes a new one
only if the disk then still has [the room that has to stay free](#the-disk-and-the-database). If you
replace the master key, the rollback guard key or the [login index
key](#the-key-of-the-login-index), keep the old one as long as you keep a backup from its time.

People can go on chatting while the relay writes a backup, but all other commands of operators wait
until it is done. `arcd admin` gives up if it cannot log in within 30 seconds.

To go back to a backup, with `B` for its file name:

```sh
systemctl stop arcd
mv /var/lib/arcd/state /var/lib/arcd/state-old
runuser -u arcd -- sh -c \
  'umask 077; head -c 32 /dev/urandom > /var/lib/arcd/keys/rollback-guard-2.key'
runuser -u arcd -- arcd storage restore --config /etc/arcd/config.toml \
  --backup /var/lib/arcd/backups/B \
  --source-master-key-file /var/lib/arcd/keys/storage-master.key \
  --source-rollback-guard-key-file /var/lib/arcd/keys/rollback-guard.key \
  --output-state-directory /var/lib/arcd/state \
  --target-rollback-guard-key-file /var/lib/arcd/keys/rollback-guard-2.key
```

The `source` keys are the ones that were in use when the backup was made. If you have replaced the
[login index key](#the-key-of-the-login-index) since, first change `login_index_key_file` and
`login_index_previous_key_file` back to what they were then. The command prints what to do next:
enter the new key as `rollback_guard_key_file` in `[storage]`, and start the relay. When everything
works, delete `state-old`.

If the restore was interrupted or ends with the exit code 3, run it again with `--resume`. If you
want to begin again instead, for example with another backup, first delete the hidden directory that
the command names. If it refuses because `/var/lib/arcd/state` exists already, you have not moved
the old directory away.

Try now and then whether you can restore a backup. The relay may run meanwhile:

1. Copy the configuration with `cp -p` to `/etc/arcd/trial.toml`. In the copy enter
   `/var/lib/arcd/trial`, which does not exist yet, as `state_dir`, and
   `/var/lib/arcd/keys/trial.key` as `rollback_guard_key_file`.
2. Make this key with the third command, and run the fourth with the copy, this directory and this
   key.
3. `arcd check-config --config /etc/arcd/trial.toml --service-user arcd` checks the whole restored
   database.
4. Delete the directory, the key and the copy. Never start a relay with them.

On a new machine install the package, but do not run `init`. Put `/etc/arcd`, `/var/lib/arcd/keys`
and `/var/lib/arcd/trust` back with their owners and modes. Make the directory
`/var/lib/arcd/backups` with the owner `arcd` and the mode 0700, and put the backup there with the
mode 0600. Then go on with the third command.

What happened after the backup is gone. These things are not in a backup either:

- open sessions, and channels that nobody has registered;
- what was written in encrypted chats. The relay still knows the chats and who takes part, but all
  of them are frozen, and their members [start them again](#encrypted-chats). A message that a
  device had not fetched yet is lost to it. The relay knows nothing of chats that are newer than the
  backup.

Never put an old copy of `/var/lib/arcd/state` back. If only the database in it is old, the relay
notices and refuses. It cannot notice if everything in it is old, or if the relay was killed and the
copy lacks only the last few changes. Then neither clients nor other relays learn that something is
missing. A backup that was restored has a new recovery epoch, which tells them.

## The check of the whole database

The relay does not trust its disk. It reads its whole database and checks every row in it when it
starts, and again when it has stored something 100,000 times, or as often as
`integrity_checkpoint_manifests` in `[storage]` says. It stores something when somebody connects,
disconnects, joins or leaves a channel, and for every message in a channel with a history. The
messages in encrypted chats do not count, and they are not part of the check.

While the relay runs, it checks the database beside its other work, and nobody waits for longer than
a few milliseconds. For a million rows this takes a few seconds, on a busy relay up to a quarter of
a minute. An account has about six rows, and a message in the history of a channel one. A backup
waits until the check is over, and the check until a backup is written.

A start with a million rows takes about five seconds. It has to go back over everything that was
stored since the last check, so it takes a little longer if that was long ago, or if the number in
the configuration is higher.

If the check at the start finds a damaged row, the relay does not start, and [the journal says
so](#the-disk-and-the-database). A relay that is running goes on, and its log has the event
[`integrity_checkpoint_refused`](#warnings-and-errors). A damaged message in an encrypted chat stops
neither.

If the relay was killed or the power has failed, the next start takes longer. It reads the whole
file from the disk, and refuses it if any part is damaged. There is one exception: damage to what
the relay has stored last looks like a change that was interrupted. Then the relay starts without
this change, unless its rollback guard already names it.

## Replace keys

The keys are in `/var/lib/arcd/keys`. Every key has one purpose, belongs to `arcd` and has mode
0600. A key is random bytes, 64 for signing and 32 for all others; only `init` can make
`opaque-server-setup.key`. Make a new one beside the old one:

```sh
runuser -u arcd -- sh -c \
  'umask 077; head -c 32 /dev/urandom > /var/lib/arcd/keys/client-tls-2.key'
arcd identity --key-file /var/lib/arcd/keys/client-tls-2.key --service-user arcd
```

The second command prints what others have to know of it. Then change the configuration and restart
the relay. `REHASH` is enough only for a renewed [certificate from an
authority](#a-certificate-from-an-authority).

| Key | Enter the new file as |
| --- | --- |
| `client-tls`, `onion-tls` | `tls_private_key_file` of the listener |
| `account-service` | `account_service_private_key_file` in `[accounts]` |
| `invitation` | `invitation_key_file` in `[accounts]` |
| `federation-tls` | `tls_private_key_file` in `[federation]` |
| `federation-signing` | `signing_private_key_file` in `[federation]` |
| `backup-signing` | `backup_signing_private_key_file` in `[storage]` |
| `audit-signing` | `audit_signing_private_key_file` in `[moderation]` |
| `storage-master` | `master_key_file` in `[storage]` |
| `rollback-guard` | `rollback_guard_key_file` in `[storage]` |
| `login-index-g1` | see [below](#the-key-of-the-login-index) |

For most keys something else has to change too:

- `client-tls` and `onion-tls`: the `tls-pin` of the new key is the new value of
  `dns_tls_spki_sha256` or `onion_tls_spki_sha256`. All clients need the new text of
  `arcd print-onboarding`.
- `account-service`: the `account-service-public-key` of the new key is the new value of
  `account_service_public_key`, for this relay and all others of the network. All clients need the
  new text of `arcd print-onboarding`. The texts of open invitations contain the old key and do not
  work any more, so make new ones. But the invitations themselves stay valid: only a new
  `invitation` key ends them.
- `invitation`: open invitations end.
- `federation-tls` and `federation-signing`: the other relays need the new table of this relay, and
  a restart.
- `backup-signing` and `audit-signing`: the new key has to be in the trust manifest
  [first](#the-keys-for-backups-and-for-the-audit-log).
- `storage-master` and `rollback-guard`: replace them only together with a restore. Make a backup
  and restore it with new keys, the master key with `--target-master-key-file`.
- `opaque-server-setup` and `opaque-fake-credential`: never replace them. With another setup key no
  password is valid any more.

For the signing key of an operator change `signing_key_fingerprint` in the table of the operator,
and for the operator's TLS key `tls_spki_sha256`. If the listener `admin-tls` gets a new key, tell
the operators its `tls-pin`. If you use `access_token_key_file`, tell everybody the new token.

### The keys for backups and for the audit log

The relay refuses to start if its own trust manifest does not list the key with which it signs.
Before you change the configuration, add the new key to `backup-trust.toml` or `audit-trust.toml` in
`/var/lib/arcd/trust`, and keep the old one:

```toml
[[key]]
public_key = "<public-key that arcd identity --key-file prints>"
not_before = 0
not_after = 9223372036854775807
```

A key counts from `not_before` to just before `not_after`, in seconds since 1970. These times are
compared with the time that a backup or an event names itself. Whoever has a stolen key can sign a
wrong time, so only two things protect you: that a stolen key is not in the manifest, and that you
know where your backups come from.

- Backups: a backup can be restored as long as the key that signed it is listed. If a backup key was
  stolen, replace it, make a new backup and remove the row of the old one.
- Audit log: never remove a row. The checkpoints of the log stay for ever, and without the keys that
  signed them the relay does not start.

`init` lets both keys count without an end. If you set one, replace the key before that time.
Afterwards the relay does not start any more. One that still runs with such an audit key answers
every command except `PING` with `AUDIT_KEY_EXPIRED`, and one with such a backup key makes no more
backups.

### The key of the login index

The coordinator finds an account by a keyed hash of its login name. Only the login itself can move
this entry to another key, so the change takes two steps with time between them:

```sh
systemctl stop arcd
runuser -u arcd -- sh -c \
  'umask 077; head -c 32 /dev/urandom > /var/lib/arcd/keys/login-index-g2.key'
runuser -u arcd -- arcd storage login-index-rotate-start --config /etc/arcd/config.toml \
  --new-key-file /var/lib/arcd/keys/login-index-g2.key
```

It prints what to enter in `[storage]`: the new key as `login_index_key_file` and the old one as
`login_index_previous_key_file`. Start the relay. An account moves to the new key when somebody logs
in to it with the password. Later stop the relay and run
`arcd storage login-index-rotate-finish --config /etc/arcd/config.toml`. It refuses as long as
accounts are left and says how many; those that were deleted in the last 30 days count too. The
relay then goes on with both keys. When the command has finished, remove the line with
`login_index_previous_key_file` and start the relay. Delete the old key when you have no backup from
its time any more: without it such a backup cannot be restored.

If one of the two commands was interrupted or ends with the exit code 3, the change may have been
written all the same. Run `check-config` before you change the configuration. If it says that the
database belongs to other keys, the change was written, and you go on as if the command had
succeeded. Otherwise run the command again. It can say the same, because `check-config` cannot look
into a database that was not closed.

## Read the log

The relay writes to `/var/lib/arcd/logs/arcd-<hour>.log`, where `<hour>` counts the hours since
1970, and deletes these files after `log_retention_hours`. There are no messages, passwords or
network addresses in them. Why the relay did not start, or why it stopped, is in the journal:
`journalctl -u arcd`. To watch a relay, look for lines with `severity=error` and
`severity=critical`: something is wrong with the relay or its machine.

```sh
grep -ahE 'severity=(error|critical)' /var/lib/arcd/logs/*.log
```

If the power has failed, the last lines before that can be missing, and there can be zero bytes in
their place. With `-a`, `grep` reads such a file all the same.

Every line begins with `event`, `severity`, `utc`, `server` and `version` and ends with
`correlation`. The other fields are there only if they fit the event. Here one line is broken into
two:

```
event=connection_closed severity=warning utc=1798189387 server=UYJIWMcmyE9xHBBFHx90YQ
version=1.0.0-rc.3 purpose=client_tls error=admission_refused correlation=9788763189198629011
```

`utc` is the time in seconds since 1970; `date -d @1798189387` makes it readable. `purpose` names
the kind of listener. `count` is a rounded number: `le_100` means at most 100, `gt_100k` more than
100,000. `correlation` only tells lines apart.

| Event | Severity | Meaning |
| --- | --- | --- |
| `process_started` | info | the relay starts |
| `storage_recovered` | info | the database is open and in order |
| `state_core_ready` | info | the relay is ready to work |
| `listener_opened`, `listener_closed` | info | a listener takes connections, or no more |
| `shutdown_quiesce`, `shutdown_drain` | info | the relay begins to stop, and finishes its work |
| `shutdown_flush`, `shutdown_stop` | info | the last lines go out, and the relay ends |
| `crash` | critical | a fault in the program: please report it. Only in the journal |
| `connection_admitted` | info | somebody is connected |
| `connection_refused` | warning | the relay did not take a connection ([why](#connections)) |
| `connection_closed` | differs | a connection has ended ([why](#connections)) |
| `tls_handshake_failed` | warning | the other side left, was slow, is unknown or has no TLS 1.3 |
| `alpn_rejected` | warning | the other side wants another protocol, or does not say which one |
| `accept_failed` | error | a listener could not take connections ([why](#connections)) |
| `account_request_refused` | warning | a login has failed ([why](#logins-and-accounts)) |
| `admin_authenticated` | info | an operator has logged in |
| `admin_rejected` | warning | the login of an operator has failed |
| `admin_action` | info | a command of an operator was carried out |
| `admin_action` | warning | it was refused or has failed |
| `reload_applied` | info | the relay has read its configuration again, and it is in effect |
| `reload_rejected` | warning | it has refused it ([why](#change-the-configuration)) |
| `federation_link_established` | info | the link to another relay works |
| `federation_link_closed` | info | a link has ended ([why](#links-to-other-relays)) |
| `federation_link_closed` | warning | an error has ended it ([why](#links-to-other-relays)) |
| `federation_link_failed` | warning | a link did not come to work ([why](#links-to-other-relays)) |
| `storage_refused` | error | changes cannot be stored ([why](#the-disk-and-the-database)) |
| `storage_resumed` | info | changes are stored again |
| `storage_read_failed` | error | stored data cannot be read ([why](#the-disk-and-the-database)) |
| `storage_indeterminate` | critical | the disk has failed ([more](#warnings-and-errors)) |
| `integrity_checkpoint_refused` | error | the database is damaged ([more](#warnings-and-errors)) |
| `audit_checkpoint_refused` | error | old events stay for now ([more](#warnings-and-errors)) |
| `conversation_rows_damaged` | error | encrypted chats are damaged ([more](#warnings-and-errors)) |
| `conversation_check_failed` | error | a fault of the relay ([more](#warnings-and-errors)) |
| `overload_class_changed` | warning | memory gets short, or free ([more](#warnings-and-errors)) |
| `memory_exhausted` | warning | there was no memory for a new connection |
| `clock_distrusted` | warning | the clock of the machine is wrong ([more](#warnings-and-errors)) |
| `clock_trusted` | info | the clock has been right for ten minutes |
| `hardening_warning` | warning | the relay may not lock its memory: keys can get into the swap |
| `log_dropped` | warning | `count` lines are missing here ([why](#warnings-and-errors)) |

### Connections

`event=accept_failed` means that a listener could not take connections. The line comes at most once
a minute for each listener, and `count=le_100` in it means up to 100 failures since the line before.
With `error=limit_exceeded` the relay or the whole machine has no more open files: raise
`LimitNOFILE` of the service, or the limit of the machine. The figure `accepts_failed_60s` of
`STATS RATES` counts these failures.

`event=connection_refused` says in `error` why the relay did not take a connection:

- `admission_refused`: too many connections from one address, or too fast; no memory for more; or a
  [web page](#a-listener-for-browsers) that may not connect.
- `limit_exceeded`: `client_connections` in `[limits]` is reached.
- `authentication_failed`: this user may not connect to the listener `admin-local`. If the relay
  does not know the TLS key of an operator, the event is `tls_handshake_failed`.

`event=connection_closed` says in `error` why a connection has ended. It has no `error` if the
session was over, for example because the client sent `QUIT`:

| Error | Meaning |
| --- | --- |
| `transport_loss` | the connection broke, or the client closed it without `QUIT` |
| `ended_by_operator` | an operator ended the session or suspended the account |
| `admission_refused` | wrong access token, refused registration, or unknown key of an operator |
| `deadline` | the client did not register in time, or did not answer a `PING` |
| `protocol_error` | the client sent a line or a WebSocket frame that no client may send |
| `slow_consumer`, `write_stall` | the client did not read what the relay had for it |
| `read_stall` | the relay had no memory for a line of the client for 30 seconds |
| `memory_exhausted` | the relay had too little memory, or too many long answers to send |
| `network_reset` | on an edge: it had no link for too long, or got the state of the network anew |
| `internal` | a fault here or at the coordinator |
| `cancelled` | the relay stopped |

If clients wait long until they are connected, compare `tls_handshakes_in_progress` in
[`STATS RUNTIME`](#figures) with the limit [`tls_handshakes`](configuration.md#limits). When nearly
all are in use, connections that say nothing can hold the others back, each for ten seconds. Block
the networks from which they come, or raise the limit if the relay has the memory for it.

If clients cannot connect and the log says nothing about it, look at the messages of the kernel with
`journalctl -k`. A firewall that follows connections has room for a certain number of them, and one
that has ended still counts for two minutes. `nf_conntrack: table full, dropping packet` means that
the system drops new connections: raise `net.netfilter.nf_conntrack_max`.

### Logins and accounts

If a login or a request for an account fails, the client learns little about the reason, on purpose.
The log has it in `event=account_request_refused reason=<reason>`, without a name. In a network that
is the log of the coordinator, even if the client is connected to an edge. Only what an edge refuses
by itself is in its own log: every login while it has no link, and with `registration = "open"` new
accounts above the [rate](configuration.md#limitsratename) `account_creation`.

| Reason | Meaning |
| --- | --- |
| `request_unreadable` | the client has an outdated key of the account service |
| `no_live_exchange` | the second message came too late, or without a first one |
| `rate_limit` | too many attempts, or too many new accounts |
| `unproven` | wrong password or device key, or the account is unknown or suspended |
| `not_created` | the policy, the invitation or the login name does not allow the account |
| `owns_channel` | the account is the only owner of a channel and cannot be deleted |
| `unavailable` | the account service had no storage or no reliable clock, or the edge no link |

### Links to other relays

`event=federation_link_closed` says in `reason` why a working link has ended, and
`event=federation_link_failed` why a link did not come to work. The log does not name the other
relay; `LINKS` shows which links are down. Each of the two relays writes what it has seen itself, so
look into both logs:

| Reason | Meaning |
| --- | --- |
| `cancelled` | this relay stops, or an operator has ended the link with `SQUIT` |
| `peer_closed` | the other relay has ended the link. Its log says why |
| `refused` | the coordinator does not take this edge back, for example after `PEER QUARANTINE` |
| `transport` | the connection broke. On a busy link this can also be the end of the other relay |
| `no_answer` | the other relay has said nothing for 25 seconds |
| `overload` | this relay did not get to the messages of the other one for 30 seconds |
| `slow_consumer` | the other relay did not take what it had asked for |
| `limit` | a limit is reached, or this relay had no memory, storage or clock to go on |
| `connect`, `connect_timeout` | the coordinator does not answer at the address in `endpoints` |
| `tor` | the way through Tor failed: Tor does not run here, or the onion service does not |
| `tls_key` | the other relay has another TLS key than this one expects, see below |
| `tls` | TLS failed for another reason, or the other relay did not show a key that this one knows |
| `hello_server_id`, `hello_signature`, `hello_role`, `hello_network` | it does not fit, see below |
| `hello_version`, `hello_unreadable` | the relays have different versions of `arcd` |
| `hello_closed`, `hello_timeout` | the other relay broke off the greeting. Its log says why |
| `hello_replayed` | somebody between the relays has repeated an old greeting |
| `duplicate` | there is a link already, see below |
| `unwanted` | an operator gave the command `SQUIT` while the link was being made |
| `internal` | a fault of this relay: please report it |

If the keys or anything else of the two relays does not fit, compare the `[[federation.peer]]` table
on each of them with what `arcd identity` prints now on the other one.

The coordinator refuses a second link of the same edge with `duplicate`. If an edge comes back after
its connection broke without a word, the coordinator may need 25 seconds to notice that the old link
is dead. If it goes on for longer, two relays run with the same keys: stop one of them.

The following reasons mean that the relays do not understand each other: `misaddressed`,
`out_of_turn`, `wrong_origin`, `unreadable_line`, `unreadable_object`, `unexpected_frame`,
`broken_object`, `wrong_acknowledgement` and `contradiction`. If both have the same version of
`arcd`, this is a fault: please report it. An edge that has a wrong copy of the state gets a new one
over the next link, and its clients have to connect again.

### Warnings and errors

- `event=storage_indeterminate`: the disk has failed, and the last change is perhaps not stored. The
  relay ends, and the next start finds out. Look into the log of the kernel.
- `event=conversation_rows_damaged count=<number>`: that many rows of encrypted chats cannot be
  read. The chats go on without them, and their members may have to start them again. The disk or
  the file system has damaged the database: look at both, and consider restoring a backup.
- `event=conversation_check_failed`: a request made the check of an encrypted chat fail in a way
  that must not happen. The relay has refused the request and goes on. This is a fault of the relay:
  please report it.
- `event=overload_class_changed class=<class>`: the memory pool gets full, or empty again. From 80 %
  on (`no_guests`) the relay takes no new guests and answers no long questions such as `LIST`. From
  90 % on (`no_new_connections`) it takes no new clients and no new channels. From 95 % on (`evict`)
  it closes the connections for which the most output waits, until 85 % are left. With `normal`
  there is enough memory again. If the event comes often, raise `memory_budget_bytes` in `[server]`.
- `event=clock_distrusted`: the clock of the machine has jumped, or does not run at the right speed.
  Let a time service such as `systemd-timesyncd` set it. Until it has run well for ten minutes,
  invitations do not count, and only old files of the log are deleted because of their age. If the
  clock was set back, these ten minutes begin only when it has reached the old time again. A restart
  of the relay ends the wait, because the relay trusts the clock that it finds when it starts. After
  a clock was set back, new messages in some channels have [the time of the last
  one](#message-history) for a while.
- `event=integrity_checkpoint_refused`: [the check of the whole
  database](#the-check-of-the-whole-database) has failed. With `error=storage_damaged` it has found
  rows that are lost or cannot be read, and the relay will not start again with this database: look
  at the disk, and restore a backup. With any other error remove the cause. The relay tries again
  later. As long as no check succeeds, a start takes longer and longer, and after a million changes
  the relay refuses new ones.
- `event=audit_checkpoint_refused`: the relay could not replace old events of [the audit
  log](#the-audit-log) by a summary. They stay, and it tries again an hour later. Look whether the
  disk is full.
- `event=log_dropped count=<number>`: that many lines before this one are missing. There were too
  many at once, the disk had no room for them, or the file was not one that only `arcd` may read and
  write (mode `0600`). So that nobody can fill the disk by connecting again and again, the log also
  leaves out what it has said 1,000 times in the same minute, with the same event, `purpose`,
  `error` and `reason`. It says that lines are missing at most once a minute, and when the relay
  ends.

### The disk and the database

The relay keeps a part of the disk free: `disk_reserve_bytes` or `disk_reserve_percent` of the file
system, whichever is more, and another 256 MiB. With the defaults that is 100 GB of a disk of 2 TB.

If less is free, a running relay goes on but stores nothing. Messages still go through, except in
encrypted chats, in channels with a history, and if somebody on another relay would get them. But
nobody can come in, join or leave, and every command but `PING` is answered with
`STORAGE_UNAVAILABLE`, even `DIE`. A link to another relay needs room at both ends. So an edge loses
[its link](#when-the-link-is-down), and a coordinator the links of all edges. Make room, for example
by deleting old backups, and everything works again without a restart. If the relay was killed while
it wrote a backup, a hidden file of it is there too, whose name begins with `.agenc-backup-tmp`. The
next backup deletes it.

To stop a relay without room use `systemctl stop arcd`. It may have no room to close its database.
Then make room before the next start, which repairs the database.

The stored data has a limit too, `database_max_bytes`, and so has the size of a backup,
`backup_max_bytes`. When one of them is reached, the relay refuses every change that needs more
room: nobody can come in or join any more, and encrypted chats and channels with a history take no
messages. Whatever ends or is deleted still goes, and your commands work, except that no backup can
be larger than `backup_max_bytes`. So there is room again when sessions end and old messages go. To
make room at once, raise the limit, lower `total_max_bytes` in `[conversations]`, or delete
histories with `CHANNEL HISTORY PURGE`. `STATS STORAGE` shows how much there is. An edge refuses
nothing because of these limits, for it stores only what it also deletes by itself.

A [reload](#change-the-configuration) changes both limits, but sets neither below what there is. A
restart does: the relay then works as if it had just reached the limit, until enough has gone.

When a change cannot be stored, the log has the event `storage_refused`, whose `error` says why. The
line comes at once and then at most once a minute; `count` says how many changes were refused since
the line before. When something is stored again, the event `storage_resumed` follows.

When something cannot be read from the database, the log has the event `storage_read_failed` with
the same errors, and also at most once a minute. Only what needed it has failed, for example a login
or a request for an encrypted chat. If it is the audit log, a line comes for every `AUDIT EXPORT`
that fails, and once an hour if the relay wants to delete these events because of their age.

| Error | Meaning |
| --- | --- |
| `filesystem_insufficient_capacity` | less of the disk is free than the relay keeps free |
| `limit_exceeded` | the change would exceed `database_max_bytes` or `backup_max_bytes` |
| `change_too_large` | an account is in too many large channels to change it at once, see below |
| `storage_damaged` | what is stored is not what the relay expects: restart it, and see below |
| any other | the disk or the file system failed: look into the log of the kernel |

A suspension, a new password and the deletion of an account end its sessions, and every channel that
they are in is stored anew. If that is more than one commit can take, end some of the sessions with
`KILL` first. `SHOW ACCOUNT` names them.

If the relay cannot use the database at all, it does not start. The journal and `arcd check-config`
then have one of these texts:

| Text | What to do |
| --- | --- |
| it is not in the state that its rollback guard names | restore a backup, see below |
| a file of it is missing | restore a backup; do not make the file by hand |
| it belongs to another relay or to other keys | look for the right keys, see below |
| owner or permissions do not fit | give the files back to `arcd` with the modes in the text |
| the file system is read-only | look into the log of the kernel, the disk may have failed |
| too little space is free | make room, see above |
| this file system is not supported | move the data to ext4 or XFS |
| the disk reported an error | restore a backup on another disk |
| a path is a symbolic link or not of the expected kind | put the real directory or file there |
| the operating system refused an access | look into the log of the kernel |
| it is damaged | look at the disk, and restore a backup |
| database rejected the operation | look into the log of the kernel |

- A database that does not fit its rollback guard is damaged, or somebody has put an old copy back.
- The keys and IDs are those from the time when the relay made the database, or from its last
  restore. While the [login index key](#the-key-of-the-login-index) is replaced, both of its files
  are needed.

## Figures

`STATS` with one of six groups shows figures, each as `name=number`. Each of these commands leaves
[an event in the audit log](#the-audit-log).

`STATS RUNTIME`: connections and memory.

| Figure | Meaning |
| --- | --- |
| `uptime_seconds` | time since the start |
| `live_client_connections` | clients that are connected |
| `tls_handshakes_in_progress` | clients that are just connecting |
| `registered_sessions` | clients that are in the chat |
| `authenticated_sessions` | those of them with an account |
| `channels` | channels of the network; an edge shows 0 |
| `memory_charged_bytes` | used memory of the pool |
| `memory_pool_bytes` | size of the pool |

`STATS STORAGE`: the database and the disk.

| Figure | Meaning |
| --- | --- |
| `logical_database_bytes` | stored data without the next figure |
| `bulk_database_bytes` | messages and one-time keys of encrypted chats |
| `database_max_bytes` | the most that both may be together |
| `database_file_bytes` | size of the file, with room in it that is free again |
| `backup_stream_bytes`, `backup_max_bytes` | size of a backup made now, and the most allowed |
| `filesystem_available_bytes` | free space on the disk |
| `filesystem_reserve_bytes` | how much of it the relay leaves alone |
| `manifest_sequence` | how often something was stored |
| `checkpoint_manifest_sequence` | the same at the last [check](#the-check-of-the-whole-database) |

`state_generation`, `storage_commit_sequence`, `nonces_reserved` and `pending_storage_constructions`
are for a report about a fault.

`STATS FEDERATION`: the links.

| Figure | Meaning |
| --- | --- |
| `configured_peers` | other relays in the configuration |
| `active_peers` | those whose link is up |
| `quarantined_peers` | those that are locked out |
| `base_outbox_objects` | changes that the edges have not confirmed; on an edge, waiting commands |
| `base_outbox_bytes` | size of these changes; 0 on an edge |
| `base_replay_events` | commands answered twice; on an edge, answers of the coordinator |

`STATS QUEUES`: work that waits. A figure that stays near its capacity shows where the relay is
slow. `waiting_input` has no capacity and is 0 most of the time; if it stays high, more comes in
than the relay can handle.

| Figure | Meaning |
| --- | --- |
| `waiting_input` | what clients and other relays have sent and the relay has not begun with |
| `client_queued_bytes` | output that waits for clients |
| `client_queue_capacity_bytes` | how much may wait |
| `federation_queued_bytes`, `federation_queue_capacity_bytes` | the same for the links |
| `crypto_jobs_in_flight` | logins, keys of channels and checks at the crypto threads or in line |
| `crypto_job_capacity` | how many the threads take at once |
| `storage_jobs_in_flight` | what the storage does, and the reads that wait for it |
| `storage_job_capacity` | how much it takes at once |
| `query_snapshots`, `query_snapshot_rows` | long answers that are being sent, and their rows |

`STATS CONVERSATIONS`: encrypted chats, on the coordinator.

| Figure | Meaning |
| --- | --- |
| `direct_conversations`, `encrypted_channels` | chats |
| `frozen_conversations` | chats that wait until a member starts them again |
| `replaced_conversations` | old chats that still have messages for somebody |
| `devices_with_key_packages` | devices that others can add to a chat |
| `conversation_bytes` | what all this takes |
| `conversation_max_bytes` | the setting `total_max_bytes` |
| `conversation_memory_bytes` | about how much memory the chats take |
| `conversation_memory_max_bytes` | the most that they may take ([more](#encrypted-chats)) |
| `links_in_progress` | devices that wait to be accepted into an account |
| `waiting_requests` | requests that the relay is working on |

`STATS RATES`: the last 60 seconds.

| Figure | Meaning |
| --- | --- |
| `client_commands_60s` | all commands of clients, also those in the next three lines |
| `client_commands_rejected_60s` | commands that were refused: a mistake, or no right to it |
| `client_commands_busy_60s` | commands above the [rates](configuration.md#limitsratename) |
| `client_commands_failed_60s` | commands that a fault of the relay or of its disk has stopped |
| `connections_admitted_60s`, `connections_rejected_60s` | connections that were taken, or refused |
| `accepts_failed_60s` | failures of the listeners |
| `authentication_started_60s` | logins that have begun, and new accounts |
| `authentication_rejected_60s` | logins that were refused |
| `operator_commands_rejected_60s` | commands of operators that were [refused](#the-audit-log) |
| `batches_stored_60s` | how often something was stored; one time can stand for many changes |

Each relay counts the commands of its own clients, without the requests for encrypted chats. An edge
does not know what becomes of a command that it sends on to the coordinator, and counts it as
carried out. `client_commands_busy_60s` also counts the commands for which the relay had no room,
and on an edge those that came while it had no link.

## After a break-in

Stop the relay before you change anything. Keep copies of `/var/lib/arcd/state`, which holds the
audit log, and of `/var/lib/arcd/logs`. Replace every key that may have been read, starting with
those that clients and other relays rely on, and tell people what happened and that they need a new
text of `arcd print-onboarding`. If the database may have been changed, restore a backup from
before. Do not switch off a check to get the relay running again.

If only the key of an operator was stolen, set `enabled = false` in the table of this operator and
send `REHASH`. That also ends the operator's sessions.
