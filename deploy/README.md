# Deployment files

Everything here is for a machine with systemd. The [operator guide](../docs/operator-guide.md) goes
on where this page ends.

| File | Goes to | What it is for |
| --- | --- | --- |
| `sysusers.d/arcd.conf` | `/etc/sysusers.d` | the account and the group |
| `tmpfiles.d/arcd.conf` | `/etc/tmpfiles.d` | the directories |
| `systemd/arcd.service` | `/etc/systemd/system` | the relay |
| `systemd/tor.conf` | `/etc/systemd/system/arcd.service.d` | the right of Tor to connect |
| `systemd/onion-only.conf` | `/etc/systemd/system/arcd.service.d` | a relay without IP sockets |
| `tor/arcd.torrc.snippet` | the configuration of Tor | the onion service |

The relay runs as the account `arcd`, and the group `arcd-sockets` is for those who may connect to
its sockets. There are directories for the configuration, the data, the sockets and the key of the
operator. `tor.conf` and the snippet are for the profiles `onion` and `dual`.

`onion-only.conf` is only for a relay that nobody reaches but through Tor or a socket, and that has
no link to other relays. It takes away the right to use IP sockets, and with it the capability for
ports below 1024.

## Install

The service calls `/usr/bin/setfacl`, which is in the package `acl`. As root, in the directory with
the sources:

```sh
install -m 0755 target/release/arcd /usr/bin/arcd
install -D -m 0644 deploy/sysusers.d/arcd.conf /etc/sysusers.d/arcd.conf
install -D -m 0644 deploy/tmpfiles.d/arcd.conf /etc/tmpfiles.d/arcd.conf
install -D -m 0644 deploy/systemd/arcd.service /etc/systemd/system/arcd.service
systemd-sysusers arcd.conf
systemd-tmpfiles --create arcd.conf
systemctl daemon-reload
```

Then run `arcd init` as root. It gives the files of the relay to the owner of `/var/lib/arcd`, and
the configuration and the key of the operator to root. The running relay can write to `state`,
`backups` and `logs` in `/var/lib/arcd` and to `/run/arcd`, only read its keys, and not see the key
of the operator or the directory of the onion service.

If the configuration names another directory to write to, for example one for the backups on a disk
of their own, the service needs it too. `systemctl edit arcd` opens a file for that:

```ini
[Service]
ReadWritePaths=/srv/arcd-backups
```

Everything in `/home`, `/root` and `/run/user` stays hidden from the service.

The relay opens its listeners itself; there is no socket activation. For ports below 1024 the
service has the capability `CAP_NET_BIND_SERVICE`, and it has no other. Every connection is an open
file, and the service allows 524,288 of them (`LimitNOFILE`). The relay does not start if its
listeners accept more connections than that.

## The sockets

The relay listens at `/run/arcd/admin.sock` for operators and at `/run/arcd/onion.sock` for Tor.
Each start of the service gives the group `arcd-sockets` access to both. Add every operator who is
not root to `arcd-sockets` and to `arcd`, whose members may read the configuration, and let them log
in again. [Tor](#tor) gets its access in another way.

The group only allows a connection. Who may give orders is decided by `allowed_uids` of the listener
and by the signing key.

While the relay runs, its directory has mode 750, and the sockets have mode 660. For the directory
`getfacl` shows `group:arcd-sockets:r-x` and `default:group:arcd-sockets:rw-`, for a socket
`group:arcd-sockets:rw-`:

```sh
stat -c '%a %n' /run/arcd /run/arcd/*.sock
getfacl -cp /run/arcd /run/arcd/*.sock
```

## Tor

The snippet makes a version 3 onion service that forwards port 6697 to `/run/arcd/onion.sock`. Tor
has to be allowed to connect there. Its account needs this right by name: Tor keeps no group but its
own, so `arcd-sockets` would not help. On Debian and Ubuntu, AppArmor confines Tor and needs a rule
as well:

```sh
install -D -m 0644 deploy/systemd/tor.conf /etc/systemd/system/arcd.service.d/tor.conf
echo '/run/arcd/onion.sock rw,' >>/etc/apparmor.d/local/system_tor
apparmor_parser -r /etc/apparmor.d/system_tor
cat deploy/tor/arcd.torrc.snippet >>/etc/tor/torrc
systemctl daemon-reload
systemctl restart tor
```

The account of Tor is `debian-tor` there. If it has another name, change it in `tor.conf`. The
service gives the right when it starts, so restart it if it runs already.

The directory `/var/lib/tor/arcd` holds the key of the onion address. It belongs to the account of
Tor, and nobody else may open it:

```sh
stat -c '%U %A' /var/lib/tor/arcd       # debian-tor drwx--S---
runuser -u arcd -- test ! -r /var/lib/tor/arcd
```

## Check the files

`scripts/check deploy` lets systemd and Tor check these files before you install them. Afterwards,
`systemd-analyze verify arcd.service` checks the installed unit, and
`systemd-analyze security arcd.service` shows how well it is confined.
