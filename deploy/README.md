# Deployment files

Everything here is for a machine with systemd. The [operator guide](../docs/operator-guide.md) goes on where this page
ends.

| File | Goes to | What it is for |
| --- | --- | --- |
| `sysusers.d/arcd.conf` | `/etc/sysusers.d` | the account `arcd` of the relay, and the group `arcd-sockets` of those who may connect to its sockets |
| `tmpfiles.d/arcd.conf` | `/etc/tmpfiles.d` | the directories for the configuration, the data, the sockets and the key of the operator |
| `systemd/arcd.service` | `/etc/systemd/system` | the relay |
| `systemd/onion-only.conf` | `/etc/systemd/system/arcd.service.d` | only for a relay that nobody reaches but through Tor or a socket, and that has no link to other relays: takes away the right to use IP sockets, and with it the capability for ports below 1024 |
| `tor/arcd.torrc.snippet` | the configuration of Tor | the onion service, with the profiles `onion` and `dual` |

## Install

The service calls `/usr/bin/setfacl`, which is in the package `acl`. As root, in the directory with the sources:

```sh
install -m 0755 target/release/arcd /usr/bin/arcd
install -m 0644 deploy/sysusers.d/arcd.conf /etc/sysusers.d/arcd.conf
install -m 0644 deploy/tmpfiles.d/arcd.conf /etc/tmpfiles.d/arcd.conf
install -m 0644 deploy/systemd/arcd.service /etc/systemd/system/arcd.service
systemd-sysusers arcd.conf
systemd-tmpfiles --create arcd.conf
systemctl daemon-reload
```

Then run `arcd init` as root. It gives the files of the relay to the owner of `/var/lib/arcd`, and the configuration
and the key of the operator to root. The running relay can write to `state`, `backups` and `logs` in `/var/lib/arcd` and
to `/run/arcd`, only read its keys, and not see the key of the operator or the directory of the onion service.

The relay opens its listeners itself; there is no socket activation. For ports below 1024 the service has the capability
`CAP_NET_BIND_SERVICE`, and it has no other. Every connection is an open file, and the service
allows 524,288 of them (`LimitNOFILE`). The relay does not start if its listeners accept more connections than that.

## The sockets

The relay listens at `/run/arcd/admin.sock` for operators and at `/run/arcd/onion.sock` for Tor. Each start of the
service gives the group `arcd-sockets` access to both. Add the account of Tor to this group and restart Tor. Add every
operator who is not root to `arcd-sockets` and to `arcd`, whose members may read the configuration, and let them log in
again.

The group only allows a connection. Who may give orders is decided by `allowed_uids` of the listener and by the signing
key. Never put the number of `arcd-sockets` into `allowed_gids`, because Tor is a member too.

While the relay runs, its directory has mode 750, and the sockets have mode 660. For the directory
`getfacl` shows `group:arcd-sockets:r-x` and `default:group:arcd-sockets:rw-`, for a socket `group:arcd-sockets:rw-`:

```sh
stat -c '%a %n' /run/arcd /run/arcd/*.sock
getfacl -cp /run/arcd /run/arcd/*.sock
```

## Tor

The snippet makes a version 3 onion service that forwards port 6697 to `/run/arcd/onion.sock`. The directory
`/var/lib/tor/arcd` holds the key of the onion address. It belongs to the account of Tor, here `debian-tor`, and nobody
else may open it:

```sh
test "$(stat -c '%U %a' /var/lib/tor/arcd)" = 'debian-tor 700'
runuser -u arcd -- test ! -r /var/lib/tor/arcd
```

## Check the files

`scripts/check deploy` lets systemd and Tor check these files before you install them. Afterwards,
`systemd-analyze verify arcd.service` checks the installed unit, and `systemd-analyze security arcd.service` shows how
well it is confined.
