# Encrypted conversations (ARC-MLS/1)

This document describes the end-to-end encrypted conversations of AgenC Relay: the devices of an
account, the conversations, what the server does, what a client does, and the bytes between them. It
is for authors of clients and for engineers who change the service.

*The server* is the relay that keeps the accounts and the conversations: a single node, or the
coordinator of a network with several relays (section 12). *The plain chat* is everything that is
not encrypted. Connections, registration, the other logins and the plain chat are the subject of
[client-protocol.md](client-protocol.md), the threads and the storage of the server that of
[architecture.md](architecture.md).

The crate `agenc-relay-conversations` has the formats, the rules, the checks and the client side of
MLS. The service is in `crates/agenc-relay-runtime/src/conversations`. Comments in the code refer to
the sections of this document by their numbers.

The protocol has had no independent security review.

## 1. Overview

A conversation is one MLS group (RFC 9420). It is either a **direct** conversation between two
accounts or a **channel** with a name. Every device of every participating account is one member of
the group.

MLS gives the members of a group common keys. This text uses its words:

- Each member has a **leaf** in the **ratchet tree** of the group. The tree holds the public keys.
- A **commit** changes the group. It carries **proposals**, for example to add or to remove a
  device, and starts the next **epoch**, which has new keys.
- With a **key package** of a device, others can add the device while it is offline. With the
  **Welcome** that they make, it enters the group.
- With the **group information** of the current epoch a device can add itself. It does that with an
  **external commit**.

The server is an ordering and storage service that nobody has to trust with content. For each
conversation it keeps one numbered log. Membership changes and messages are entries of that log.
Every device reads the log from front to back and reaches the same state.

The design follows five rules:

1. **Every device works alone.** No operation waits for another device to be online. A person is
   added, removed, or written to while they are offline.
2. **The first valid change wins.** The server orders changes and accepts one change per group
   epoch. Whoever loses the race reads the log and tries again.
3. **The server checks what it can see.** Membership changes are signed and public to the server, so
   it refuses invalid ones before they enter the log. Clients check them again and do not rely on
   the server.
4. **Every request can be repeated.** A client that lost an answer asks again or finds the result in
   the log.
5. **Every failure has a way out.** A device that lost its state rejoins by itself. A conversation
   that cannot continue is replaced by a new one.

### 1.1 What the server can and cannot do

- It **cannot** read a message, forge a message or a membership change, or add a device to an
  account.
- It **sees** who takes part in which conversation, the names, topics and settings of channels, the
  devices of each account with their names, and the time and size of each entry.
- It **can** refuse service, delay or drop entries, and have a device or an account removed from a
  conversation by claiming that it was unlinked or has left. Dropped or reordered messages, and
  different histories shown to different members, are detected (section 9.3).
- It **is trusted once** for the root key of an account that a client meets for the first time,
  until people compare safety numbers (section 3.5).

### 1.2 Not included

A new device does not get old messages. There are no files and no read receipts. Who takes part in a
conversation is not hidden from the server.

## 2. Cryptography and encoding

### 2.1 MLS

There is one cipher suite and no negotiation:

```text
MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44   (0x0020)
```

It is defined in draft-ietf-mls-pq-ciphersuites-09. Key agreement combines ML-KEM-768 with X25519
(X-Wing), so recorded traffic stays confidential unless both are broken. Leaf signatures use
ML-DSA-44.

An X25519 result of zero is an error for whoever encrypts and for whoever decrypts. Not every
library checks this by itself.

### 2.2 Signatures and sealing outside MLS

Every other signature in this document is the composite signature `MLDSA65-Ed25519-SHA512` of RFC
10073: an ML-DSA-65 and an Ed25519 signature over the same message, valid only if both are valid. A
public key has 1,984 bytes, a signature 3,373 bytes, and a private key 64 bytes: the ML-DSA seed
followed by the Ed25519 seed. The context string of the signature is given with each use.

```text
fingerprint(public_key) = SHA-256("agenc-chat signing key v1" || public_key)
```

*Sealing* to a public key is HPKE (RFC 9180) in base mode with X-Wing, HKDF-SHA256 and
ChaCha20-Poly1305. The result is the encapsulated key (1,120 bytes) followed by the ciphertext. The
info string is given with each use, and there is no additional data.

### 2.3 Hashes

```text
Hash(label, data) = SHA-256(uint8(length(label)) || label || data)
```

Labels are ASCII and start with `ARC-MLS/1 `. The text below leaves the prefix out:
`Hash("epoch", x)` means `Hash("ARC-MLS/1 epoch", x)`. For example, `Hash("leaf key", "leaf")` is
the SHA-256 of the byte 0x12, the 18 characters `ARC-MLS/1 leaf key` and the 4 characters `leaf`:

```text
85ce6e1226686f3f6136ddd4d358bc7f081080ddc72d48fe264d14df883a6405
```

### 2.4 Encoding

Structures use the TLS presentation language (RFC 8446, section 3) with the variable-length vectors
of RFC 9420, section 2.1.2, written `<V>`. Integers are big-endian. Every text is UTF-8: names,
labels, nicknames, topics and messages. A decoder rejects unknown enumeration values, vectors longer
than their stated limit, lengths that are not in minimal form, lists that are not sorted or not
unique where the text requires it, and trailing bytes.

```text
opaque AccountId[16];        // the random part of the textual a_... identifier
opaque DeviceId[16];
opaque Fingerprint[32];
opaque ConversationId[32];
opaque UserId[16];           // a session of a client, only between relays (section 12)

struct {
    AccountId   account;
    Fingerprint root;
} Principal;
```

A `Principal` names an account together with the root key that speaks for it. A `network_id` in a
structure is the ID of the network. The client has it from the onboarding descriptor
([client-protocol.md](client-protocol.md)).

## 3. Identity

### 3.1 The root key

Every account has one root key, a composite key pair. The client creates it before it creates the
account and sends its fingerprint inside the sealed account-creation exchange
([client-protocol.md](client-protocol.md)), so no relay that forwards the exchange can replace it.

The server stores the fingerprint of the root key with the account. The private root key is stored
on every device of the account (section 5). It signs the credentials of the devices (section 3.2)
and rosters (section 3.3), and nothing else.

### 3.2 Devices

A device holds two key pairs that it creates itself:

- the **login key**, a composite key that authenticates the device to the server (section 4); and
- the **leaf key**, an ML-DSA-44 key that signs for the device inside MLS groups.

```text
login_hash = fingerprint(login_public_key)
leaf_hash  = Hash("leaf key", leaf_public_key)
DeviceId   = first 16 bytes of leaf_hash
```

A device never changes its keys. A device that was removed and wants to come back creates new keys
and is a new device.

The root key signs the leaf key once. The device does this itself as soon as it has the root key.
The result is its credential, which it shows in every group:

```text
struct {
    AccountId account;
    opaque    root_key[1984];
    opaque    signature[3373];       // context "agenc-chat device credential"
} Credential;
```

The signature covers `network_id || Principal || leaf_hash`. Everybody who sees the credential can
check without the server that the device was accepted into the account. Neither the server nor a
member of a group can therefore make up a device of somebody else. A credential does not expire.
Whether the device still belongs to the account, the roster says.

### 3.3 The roster

The roster is the list of the devices that an account has now, signed by the root key.

```text
struct {
    opaque leaf_hash[32];
    opaque login_hash[32];
    opaque name<V>;                  // 0 to 32 bytes, UTF-8, chosen by the person
    uint64 added_at;                 // Unix seconds
} RosterDevice;

struct {
    uint16       version;            // 1
    opaque       network_id[32];
    AccountId    account;
    opaque       root_key[1984];
    uint64       number;
    uint64       issued_at;          // Unix seconds
    RosterDevice devices<V>;         // 0..16, sorted by leaf_hash, no DeviceId twice
} RosterBody;

struct {
    RosterBody body;
    opaque     signature[3373];      // context "agenc-chat account roster"
} Roster;
```

The signature covers the encoded `body`. `number` only grows. It is the server's time in Unix
milliseconds (section 4), or one more than the highest number that the client knows, whichever is
larger.

A device is **certified** when the newest known roster of its account is signed by the root key of
the principal it claims and lists its `leaf_hash`. If the server answers `none` (section 11.4) for
an account that has a device in the group, none of its devices is certified.

The server accepts a roster when the signature is valid, the network matches, the fingerprint of
`root_key` equals the fingerprint stored with the account, and `number` is greater than that of
every earlier roster of the account. The number may be at most 60 seconds ahead of the server's
clock, or exactly one more than the highest earlier one. Without this limit one roster with a very
high number would block the account for good. The roster proves its own authority, so any device may
deliver it. Everyone who may read a roster sees the names of the devices.

A new roster **drops** a device if it no longer lists the device's pair of `leaf_hash` and
`login_hash`. In the same transaction the server

- deletes the key packages of the device,
- stops delivering to it, and
- appends a directory entry (section 8.1) to every conversation that is not frozen, in which the
  account takes part and whose group contains the device.

It then ends the session of the device. If a roster gives devices to an account that had none, the
server appends a directory entry to every conversation that is not frozen and in which the account
takes part. So the others learn that they can add it, for example after a new root key. With every
new roster the devices of the account get the notice `changed` (section 11.3), also the one that
delivered it.

A client remembers the highest roster it has seen for each account. It refuses a roster with a lower
number, and a different roster (one with other bytes) with the same number. If the server has no
roster for an account, the client forgets the devices and keeps the number. It then accepts a roster
that has this number or a higher one.

### 3.4 Changing the root key

A person who has neither a device nor a backup of the root key, or who has to fear that somebody
copied it, replaces the root key with the account password. The login with the password carries the
new fingerprint in its sealed final message ([client-protocol.md](client-protocol.md)). So only
someone who knows the password can do this, and no relay that forwards the exchange can. The server
then

- drops the old roster but remembers its number,
- treats every device as dropped, as described in section 3.3,
- ends all sessions that the account has, also those that logged in with the password, and
- accepts only rosters of the new root key from then on.

If the server already has this fingerprint, nothing changes. The sealed answer names the account,
the fingerprint of its root key, and the highest number that any roster of the account had, so that
the client can go on from there.

To everyone else this is a new identity. Section 10.6 says how clients react.

### 3.5 Safety numbers

Two people verify each other by comparing one number, for example by voice or by scanning it.

```text
digest = SHA-512(uint8(length(label)) || label || network_id || low || high)
         where label is "ARC-MLS/1 safety number", and low and high are the two
         principals in ascending order of their bytes
number = twelve groups of five digits; group i (0..11) is the big-endian integer
         in the bytes 5*i to 5*i+4 of digest, modulo 100000
```

An example: the network ID is 32 times the byte 0x07. One account is 16 times 0x01 with the root
fingerprint 32 times 0x11, the other is 16 times 0x02 with 32 times 0x22. Their number is

```text
29469 93495 98817 96670 18038 41500 39694 69637 14868 48966 44557 67726
```

After a match the client marks the principal as verified. A later change of the root key removes the
mark.

## 4. Device login

A device logs in with its login key. The password is not involved. The mechanism is `AGENC-DEVICE`,
one of the mechanisms that a relay offers. It runs before the end of the registration like the
others, and its messages travel in `AUTHENTICATE` lines like theirs
([client-protocol.md](client-protocol.md)).

```text
C: AUTHENTICATE AGENC-DEVICE
S: AUTHENTICATE +
C: AUTHENTICATE <DeviceLoginStart>
S: AUTHENTICATE <DeviceLoginChallenge>
C: AUTHENTICATE <DeviceLoginFinish>
S: 903                         or 904
```

```text
struct {
    uint16    version;               // 1
    opaque    network_id[32];
    AccountId account;
    DeviceId  device;
} DeviceLoginStart;

struct {
    opaque server_id[16];            // the node that holds this connection
    opaque recovery_epoch[16];
    uint64 time;                     // server's clock, Unix milliseconds
    opaque challenge[32];
} DeviceLoginChallenge;

struct {
    opaque login_key[1984];
    opaque signature[3373];          // context "agenc-chat device login"
    opaque roster<V>;                // the newest Roster of the account that the device knows
} DeviceLoginFinish;

struct {                             // the signed content
    uint16               version;    // 1
    opaque               network_id[32];
    AccountId            account;
    DeviceId             device;
    DeviceLoginChallenge challenge;
    opaque               channel_binding[32];
} DeviceLoginContent;
```

`channel_binding` is the TLS exporter of the client's connection with the label
`EXPORTER-ARC-device-login`, an empty context and 32 bytes. A signature works only on the connection
for which it was made. A page in a browser cannot read the exporter, so it cannot log in as a
device.

The roster is never empty: a device logs in only after it has seen a roster that lists it.

`time` is the server's clock. The client counts on from it and uses it wherever this text speaks of
the server's time: for the numbers of rosters (section 3.3) and for key packages (section 7.1).

The challenge is random. The server keeps it in memory for 60 seconds and accepts it once. If a
connection asks for another one, only the last one counts.

The server handles `DeviceLoginFinish` in this order:

1. It checks the signature with `login_key`.
2. If `roster` is a roster of this account and newer than the one that the server holds, by the
   rules of section 3.3, the server installs it. Otherwise it ignores it.
3. It logs the device in if the newest roster lists it with the fingerprint of `login_key`.

So the first device of an account makes itself known with its first login. A newer roster is
installed even if it does not list the device that delivers it.

The server does not ask from which roster this one was made, and so a login could undo what another
device has changed. A client therefore sends a roster that the server has accepted or handed out
before. It sends a new one only as the first or the only device of the account (section 5).

An unknown account or device gets a challenge like any other and fails at the end. So does an
account that is suspended, and the server does not install its roster. A refusal is a `904` without
a reason. If the server cannot answer now, a client with the capability `standard-replies` gets
`FAIL AUTHENTICATE UNAVAILABLE` before the `904` and may try again.

The session is bound to the device for its whole life. A device has at most one session. When the
registration of a new one is complete, the older one ends, and the new one may take over its
nickname. The client of the older one gets `NOTE * SESSION_REPLACED`, or without `standard-replies`
`ERROR :connection replaced`. It does not connect again by itself, because that would end the new
one.

A session that logged in with the password has an account but no device. It can open a link
(section 5) and read the roster of its account, but it cannot use encrypted conversations.

## 5. Linking another device

A new device is added by any other device of the account. The person carries one code from the new
device to the old one. The code gives both sides what they need: the old device knows that it signs
the right keys, and the new device knows that it received the right account.

1. The new device creates its keys and a random 16-byte secret. It shows the secret as a code of 28
   characters in groups of four.
2. It connects without a device login, as a guest or with the password, and opens a link with
   `link_open` (section 11.4):

   ```text
   link_id = first 16 bytes of Hash("link id", secret)

   struct {
       uint16 version;                // 1
       opaque network_id[32];
       opaque login_key[1984];
       opaque leaf_key[1312];
       opaque seal_key[1216];         // X-Wing public key, only for this link
   } LinkRequest;

   request_mac = HMAC-SHA-256(Hash("link request", secret), LinkRequest)
   ```

3. The person enters the code on the old device. It fetches the request with `link_get`, checks
   `request_mac` and the network, and adds the device to the roster. With `put_roster` it delivers
   the new roster and the approval of the link:

   ```text
   struct {
       Principal principal;
       opaque    roster_hash[32];     // Hash("roster", Roster)
       opaque    sealed_root[1200];   // the private root key, sealed to seal_key
   } LinkApproval;

   approval_mac = HMAC-SHA-256(Hash("link approval", secret), LinkApproval)
   ```

   `sealed_root` holds the 64 bytes of the private root key, sealed (section 2.2) with the info
   string `ARC-MLS/1 link root key`.

4. The new device gets the notice `changed` and fetches the link with `link_get`. It now contains
   the approval and the roster. The device checks `approval_mac`, the roster's signature, that
   `roster_hash` and `principal` belong to the roster, that the roster lists its own keys, and that
   the opened root key belongs to the principal. It stores the principal and the root key and logs
   in as described in section 4.

The code consists of the secret, the first byte of its SHA-256 and four zero bits, in the digits
`0123456789ABCDEFGHJKMNPQRSTVWXYZ` (Crockford's base32). For example, the secret with the bytes
0x00, 0x01 and so on up to 0x0F has the code `000G-40R4-0M30-E209-185G-R38E-1YZ0` and the `link_id`
`263d7e559511e7ce4314675de1a2c9c0`. The device that reads a code ignores case, spaces and dashes. It
reads `O` as `0`, and `I` and `L` as `1`.

The server keeps a link in memory for 15 minutes after the last `link_open`. It never learns the
secret.

A person who has a backup of the root key but no other device creates a device, signs a roster on
it, and logs in with that roster. The first device of a new account does the same.

## 6. Conversations

### 6.1 Group parameters

| Parameter | Value |
| --- | --- |
| Cipher suite | 0x0020 |
| Group ID | the `ConversationId`: 32 random bytes chosen by the creator |
| Credential | basic; its identity is the encoded `Credential` of the device (5,373 bytes) |
| Signature key | the device's leaf key |
| Leaf capabilities | exactly `mls10`, this suite, extension 0xF1C1, credential `basic` |
| Leaf and key package extensions | none |
| Group context extensions | `required_capabilities` and `conversation_policy` (0xF1C1) |
| Commits | `PublicMessage`, all proposals by value |
| Application messages | `PrivateMessage`, padded |
| Additional authenticated data | empty |

The capabilities of a leaf name no proposals. `required_capabilities` names the extension 0xF1C1 and
the credential `basic`, and no proposals. `conversation_policy` holds the policy (section 6.2). The
two stand in any order, and there are no other extensions. An application message is padded so that
the field `ciphertext` of its `PrivateMessage`, which ends with the authentication tag, has a
multiple of 256 bytes, and it is never empty.

One device has at most one leaf in a group. A group has at most 256 leaves.

### 6.2 The policy

The policy says what the conversation is and who may take part. It is part of the MLS group context,
so all members agree on it, and only a commit can change it.

```text
enum { direct(1), channel(2), (255) } ConversationKind;
enum { invited(1), open(2), (255) } JoinRule;
enum { members(1), admins(2), (255) } PostingRule;
enum { unlisted(0), listed(1), (255) } Visibility;
enum { member(1), admin(2), (255) } Role;

struct {
    Principal principal;
    Role      role;
} Participant;

struct {
    uint8            version;             // 1
    opaque           network_id[32];
    ConversationKind kind;
    select (kind) {
        case direct:
            Principal   low;              // two different accounts, sorted
            Principal   high;
        case channel:
            opaque      name<V>;          // canonical, with '#', at most 64 bytes
            opaque      topic<V>;         // UTF-8, at most 390 bytes
            JoinRule    join;
            PostingRule posting;
            Visibility  visibility;
            Participant participants<V>;  // 1..256, sorted, one per account
            AccountId   banned<V>;        // 0..256, sorted, unique
    };
} ConversationPolicy;
```

The canonical name of a channel is a `#` and 1 to 63 of the characters `a` to `z`, `0` to `9`, `.`,
`_`, `-` and `+`. At least one participant is an admin. No participant is banned. The network, the
kind, the two principals of a direct conversation and the name of a channel never change.

The policy **admits** a principal

- in a direct conversation, if it is one of the two principals;
- in a channel, if it is a participant; or if the channel is open and the account is neither banned
  nor a participant with another root.

Being named in the policy and having a device in the group are different things. An account **takes
part** if one of the two holds and it has not left (section 6.7). A participant without a device in
the group is invited. A person who lost all devices stays a participant and comes back with a new
device.

### 6.3 Who may do what

Three sentences describe the rules. Admins decide who is admitted. The group consists of certified
devices of admitted principals. Any member may repair the group when it does not.

A commit is authorized when all of these hold:

1. **Proposals.** It contains only `add`, `remove` and at most one `group_context_extensions`, or,
   in an external commit, `external_init` and at most one `remove`, all by value.
2. **Policy.** Only an admin of a channel changes the policy, and only within the limits of
   section 6.2. The committer's role before the commit counts. A proposal with the policy that the
   group has already is not a change.
3. **Members.** The new policy admits the principal of every leaf of the new group.
4. **Removes.** Every leaf removed by a `remove` proposal
   - has the committer's own principal; or
   - is not admitted by the new policy; or
   - is not certified (section 3.3); or
   - belongs to an account that has left (section 6.7).
5. **External commits** remove no leaf except an older leaf of the same device, which is one with
   the same signature key.
6. **Committer.** The committer's leaf keeps its credential, byte for byte, and its signature key.
7. **Form.** The commit, the new group context, every added key package with its leaf and the
   committer's leaf have exactly the form of section 6.1. The signature in the credential of every
   leaf that is new to the group is valid.

The server and the client use the same function for these rules
(`crates/agenc-relay-conversations/src/rules.rs`), except for rule 4 and for the certification of
added leaves. Only the server knows, when a commit arrives, which roster is the newest and who has
left, so it alone checks them. A client that reads the log later accepts every removal and shows who
made it. Once it has read the log to its end, it handles leaves that are not certified as described
in section 6.8.

### 6.4 Creating

The creator makes the group with its own device as the only leaf, at epoch 0, and sends the group
information and the ratchet tree. The server checks them like those of a commit (section 6.5),
checks that the creator's device is certified and that the creator is an admin of the channel or one
of the two principals, and binds the conversation:

- A direct conversation exists once per pair of accounts. If the pair already has one, the server
  answers with its ID, and the caller joins that one, unless it has to be replaced (section 6.9).
- A channel name exists once per network, across encrypted and plain channels. An encrypted channel
  never becomes a plain one.

For a direct conversation the server also checks that the two principals carry the current root
fingerprints of their accounts. Every other account that the first policy names has to accept the
account of the creator (section 7.2). As with a commit, an account that took part in a conversation
which this one replaces is exempt, as long as it has not left.

The creator chooses the ID at random and uses it once. If a conversation with this ID exists, a
device that is in its group gets the ID again.

If nothing is created, the answer says why:

- `conflict`: the name belongs to a plain channel, or to an encrypted one that the caller cannot
  replace. Or a conversation with this ID exists, and the caller's device is not in its group.
- `busy`: the server is still deleting an ended conversation with this ID.
- `forbidden`: the caller's device is not certified or did not make the group; or an account that
  has to accept the creator does not.
- `limit`: too many participants or bans, or a name or topic that is too long; or an account that
  the policy names has 1,024 conversations already; or the server has no room (section 11.5).
- `invalid`: the creator is not an admin of the channel, a root key of the pair has changed, or
  another rule is broken.

The creator then adds its own other devices and the devices of other people with an ordinary commit.

In the plain chat an encrypted channel does not exist: commands with its name are answered as for
any name that no channel has. Only `JOIN` says more, also if the client names a key. The answer is
the first line for a client with the capability `standard-replies`, and the second line for others:

```text
S: :<server> FAIL JOIN E2EE_REQUIRED #Talk :The channel is encrypted
S: :<server> 403 sam #Talk :The channel is encrypted
```

The other channels in the same `JOIN` are joined.

### 6.5 Commits

A commit is submitted together with the group information of the epoch it creates, and with one
Welcome for all devices that it adds. If it only adds devices, it may leave out the update path, as
RFC 9420 allows. The leaf of the committer then stays as it is. The server checks:

- the commit, against the current epoch, with the complete MLS rules that apply to a party without
  the group secrets: signatures, proposals, tree, parent hashes;
- that the committer is the device that sends it;
- the rules of section 6.3, and that every added leaf is certified;
- that the committer has read the log up to the last entry `left` (section 6.7), unless it joins.
  Otherwise it could bring somebody back without knowing that they have left;
- that every account which the commit newly names in the policy, or whose first device it adds,
  accepts the committer's account (section 7.2). An account that joins by itself is exempt. So is
  one that has a device in the group already, or that took part in the conversation which this one
  replaced, or in one that was replaced before, as long as it has not left;
- that an account which has left and to which the commit adds a device accepts the committer's
  account;
- that the group information is signed by the committer, matches the new group context, tree and
  confirmation tag, and has `external_pub` as its only extension;
- that the new tree and group information, read again from the bytes that will be stored, pass all
  checks of a joining device;
- that every public key which the commit brings in (path, leaves, init keys, external key) is
  usable: the server encrypts to it once (section 2.1);
- that the Welcome names exactly the added key packages.

If all checks pass and the epoch is still current, the commit becomes the next log entry and its
epoch the current one. Otherwise nothing changes, and the answer says why:

- `not_found`: there is no conversation with this ID, or its policy neither admits the device nor
  names its account. Nobody else learns that there is one.
- `frozen`: the conversation is frozen (sections 6.9 and 8.4).
- `stale`: the commit is for another epoch, or adds a device that is no longer certified, or the
  committer has not read yet that somebody has left.
- `busy`: the account has used up its commits (section 11.5).
- `forbidden`: another device made the commit; or a device joins that is not certified; or an
  account that has to accept the committer does not; or the committer's account has left and does
  not join.
- `limit`: too many devices, participants or bans, or a name or topic that is too long; or an
  account that is new in the conversation has 1,024 others already; or the server has no room
  (section 11.5).
- `invalid`: any other rule is broken, for example if the commit removes a device that may stay.

The server checks one commit of a conversation at a time, and the next one waits. If it cannot read
the group that it stored, the conversation is frozen from then on (section 8.4).

The server cannot check the encrypted path secrets, whether the membership tag, the confirmation tag
and the external key in the group information belong to the group's secrets, or the content of a
Welcome. A member can therefore submit a commit that others cannot process, or one after which the
next join cannot be processed. The others then join again (section 10.1). The author of such a
commit is not always the one who caused the damage.

### 6.6 Joining

A device enters a group in one of two ways.

**By Welcome.** Somebody added it. The server keeps the Welcome together with the ratchet tree of
that epoch until the device has acknowledged the commit that added it or a later entry, but no
longer than that commit (section 8.3). The Welcome itself therefore carries no ratchet tree. The
device joins at that epoch and reads all later entries.

**By external commit.** The device adds itself with the current group information, which the server
hands out to every device whose principal the policy admits. This is how

- a newly linked device enters the conversations of its account;
- a device that lost its state, or stayed away longer than the server keeps entries, returns;
- an invited person accepts; and
- anyone enters an open channel.

If an older leaf of the device is still in the group, the same commit removes it.

The server also hands the group information to a device whose account the policy names with an older
root key. That device cannot join, but its client can show what the conversation was and replace it
(section 6.9).

A device whose own leaf is in the group that the server shows was added by somebody. It asks for the
Welcome first: if it joined by itself, it would skip the entries since then. Only if there is no
Welcome that it can use, it joins by external commit.

A device cannot read entries from before it joined. Before it uses a group it checks that the group
has the ID of the conversation and the form of section 6.1, that the policy is one of this network,
the credential of every leaf, and that the policy admits the principal of every leaf. It refuses a
group that would not take it past the highest epoch that it has seen.

### 6.7 Inviting, leaving and removing

**Inviting.** An admin adds the principal as a participant. If the server hands out key packages of
the person's devices, the same commit adds the devices, and they can read everything from then on,
even while they are offline. Otherwise the person is invited and joins by external commit. If an
admin turns an open channel into one for invited people, the same commit names everybody who is in
the group. Otherwise it would have to remove them (rule 3 of section 6.3). They need not accept the
admin's account.

**Leaving.** A person leaves a channel with the request `leave`, for all devices of the account at
once. In one transaction the server stops delivering to them, no longer lists the conversation for
the account, and appends an entry `left`. The members then remove the leaves (section 6.8), and an
admin's client also removes the participant from the policy. Until then the devices that are still
in the group can neither send nor commit.

If the account joins again, or a commit adds a device of it or names it in the policy anew, this
ends the leaving for all its devices that are still in the group. Adding or naming it again needs
its consent (section 6.5). To invite somebody again whom the policy still names, an admin first
removes the participant.

The server refuses the request of an admin with `forbidden` if no other admin has a device in the
group: that person first names another admin or closes the channel. Declining an invitation is the
same request. A frozen channel (section 8.4) can be left too. Its log then gets no entry, but that
of the channel which replaces it does (section 6.9). A direct conversation cannot be left, only
closed: the answer is `invalid`.

**Removing.** An admin's commit removes the participant from the policy, or bans the account, and
removes all leaves that are no longer admitted. It takes effect for everyone when it is in the log.
In an open channel only a ban removes somebody.

### 6.8 Devices that are no longer certified

A leaf that is not certified must go: the device was unlinked, the account was deleted, or its root
key changed. The server announces it with a directory entry. The leaves of an account that has left
must go too (section 6.7). Any member may commit the removal. To avoid many equal commits, a client
waits a random time of up to 10 seconds first, unless a person wants to send a message, which has to
wait for the removal.

An account that did not leave stays a participant, and its other devices are not affected.

### 6.9 Replacing a conversation

A conversation is replaced when it cannot continue: after the server was restored from a backup or
lost the group (section 8.4), or after the root key of a person in a direct conversation or of every
admin of a channel changed. In the first two cases `sync` shows it as frozen. A new root key does
not freeze it: a client notices the change when it compares the policy with the newest rosters.

The caller simply creates the new one: `create` for the same pair or the same name then replaces the
old conversation instead of returning or refusing it. The server permits this to either account of a
direct conversation and to an account that is an admin in the policy of a channel. It compares
accounts and not root keys, so a person whose root key changed can do it.

In one transaction the server gives the pair or the name to the new conversation and freezes the old
one. The devices in its group can read what is left of the old log (section 8.3). The old
conversation does not count towards the limit of conversations.

Whoever has left the old conversation stays away from the new one, even if the new policy names
them. The caller may not know that they have left. So the log of the new conversation begins with an
entry `left` for every account that has left the old one and that the old policy still names, or
that still has a device in the old group. The caller itself is an exception: it is back.

The caller reads these entries and then invites the accounts that took part before. The server
remembers up to 1,024 of them, also from earlier replacements, because they need not accept whoever
adds them (section 6.5).

### 6.10 Closing

With `close` an admin closes a channel, and either account closes a direct conversation. As in
section 6.9, the server compares accounts and not root keys. It releases the name or the pair, tells
all other devices of the accounts that take part, and deletes the log. An account that takes part
but may not close gets `forbidden`, any other `not_found`. The operator of the network can close a
channel too ([administration-protocol.md](administration-protocol.md)), but not a direct
conversation.

When an account is deleted, the server ends all its sessions and closes its direct conversations and
the channels that have no other admin. The other conversations with a device of the account in the
group get a directory entry.

## 7. Key packages

### 7.1 Publishing

Each device keeps up to 32 one-time key packages on the server and exactly one last-resort key
package. The two look alike: only the server and the device know which one is the last resort, and
the device keeps its private keys after a use. A key package is valid for 84 days, from one hour
before it is made, and no longer valid at the time `not_after` itself. The server refuses one with a
longer lifetime. The device publishes new ones when fewer than 16 one-time packages remain, and
replaces the last-resort package after 30 days or after it was used. It keeps the private keys of a
replaced package for another 30 days.

A device sends each one-time package in one request only. If the answer is lost, it asks `sync` how
many are stored and uploads new ones: a package that was claimed in the meantime would otherwise be
handed out twice.

The server refuses more than 32 one-time packages with `limit`. Packages that have expired do not
count. It checks each package: its form (section 6.1), signature and lifetime, that both public keys
are usable (section 6.5), and that its leaf carries a valid credential and the leaf key of the
device that sends it. If a package is refused, the answer is `forbidden` for one of another device
and `invalid` otherwise. After any refusal nothing of the request is stored.

The lifetime is checked by the server and by whoever adds the device. It is not checked when a
commit or a tree is read later. The creator of a group states the same lifetime in its leaf, and
nobody checks that one. Whoever makes or checks a key package uses the server's time (section 4),
not the clock of the device.

### 7.2 Claiming

An account **accepts** another account if its setting `DIRECT-MESSAGES`
([client-protocol.md](client-protocol.md)) lets that account write to it: with `ALLOW` everybody,
with `CONTACTS` only its contacts, with `DENY` nobody. It always accepts itself. A suspended account
accepts nobody, and nobody accepts it.

To add an account to a conversation, a member device claims key packages for it. The answer holds
one key package for each device: a one-time package, which the server deletes with the claim, or the
last-resort package if none is left. A device without a valid key package is missing. The server
answers only if the account accepts the caller, or if it takes part in the conversation already, or
took part in the one which this conversation replaced, or in one that was replaced before, and has
not left since.

Otherwise the answer is `forbidden`, also if there is no such account. It is `not_found` if the
caller's device is not in the group, or if the account took part and was deleted, and `frozen` if
the conversation is frozen.

An account hands out one-time packages for 32 claims at once, and then for one more claim every
112.5 seconds, that is 32 in an hour. In between, the server hands out last-resort packages.

## 8. The log

### 8.1 Entries

Sequence numbers start at 1 and have no gaps.

```text
enum { commit(1), left(2), message(3), directory(4), (255) } EntryKind;

struct {
    uint64    sequence;
    uint64    accepted_at;           // server time, Unix milliseconds
    EntryKind kind;
    select (kind) {
        case commit:    opaque message<V>;    // MLSMessage(PublicMessage)
        case left:      AccountId account;
        case message:   opaque message<V>;    // MLSMessage(PrivateMessage)
        case directory: AccountId account;
    };
} LogEntry;
```

A directory entry says that a device was dropped from the roster of an account, that its root key
changed, that it has its first devices, or that it was deleted. It is a hint of the server and
proves nothing. The client fetches the roster. An entry `left` (section 6.7) is only the server's
word too.

### 8.2 What the server guarantees

- A message is accepted only if its epoch is the current one. All messages between two commits
  therefore belong to the epoch of the first.
- A message is accepted only if it has the form of section 6.1, the padding included. What it says
  remains unknown to the server.
- An entry is stored durably before anyone sees it.
- Every device in the group can read the commit with which it joined and all later entries, as long
  as they are kept (section 8.3). A request for an earlier entry is answered with `trimmed`.

In a channel with the posting rule `admins` the server accepts messages only from admins. Clients
ignore others.

The server refuses a message with the first of these answers that applies:

1. `not_found`: there is no conversation with this ID, or its policy neither admits the device nor
   names its account.
2. `frozen`: the conversation is frozen (sections 6.9 and 8.4).
3. `invalid`: the message does not have the form of section 6.1.
4. `forbidden`: the device is not in the group, is not certified any more, or may not write in this
   channel; or its account has left.
5. `stale`: the message belongs to another epoch.
6. `busy`: the account sends or the channel gets too many messages (section 11.5).

### 8.3 Retention

An entry is deleted

- when every device that reads the conversation has acknowledged it,
- when it is older than the retention time, which is 30 days by default, or
- when a storage limit of section 11.5 is exceeded. Then the oldest entries go first, for the limit
  of the whole server those of the largest conversations. Welcomes and trees count, and they go with
  their commit.

A device reads the conversation while it is in the group and certified and its account has not left.
The server looks at a conversation within a minute after a change, and at all of them once an hour.
Entries that were accepted within one 32nd of the retention time, about a day for 30 days, grow old
together: they go when the last of them is too old.

A device that asks for a deleted entry gets `trimmed`. It gives up its state, joins again as
section 11.4 describes for `member`, and shows a gap. If the server cannot read an entry that it
stored, the entry and those before it count as deleted.

A conversation that was replaced (section 6.9) is over when it has no entries. The server does not
list it any more.

### 8.4 After a restore

A server restored from a backup may have lost entries that clients already have. If it went on, it
would give their numbers to other entries. After a restore every conversation is therefore
**frozen**: entries that still exist can be read, nothing can be added, and the conversation has to
be replaced (section 6.9). The same happens to a single conversation if the server cannot read the
group that it stored.

A backup holds the policy of each conversation, the accounts that take part, and the last-resort key
packages. It does not hold logs, groups and Welcomes. Without them the server does not know which
devices were in a group: `sync` then says `linked` to every device of an account that had one there,
and `fetch` answers `not_found`. One-time key packages are never restored, because they may have
been handed out before.

A client recognizes a restore by a new recovery epoch in the login challenge. This is not an error.
The client tells the user that the server was restored and that the last messages may not have
reached everybody. It shows a gap in each conversation of which it knows more entries than the
server. A message whose answer was still missing has an unknown outcome. If it knows a newer roster
of any account than the server, it delivers it.

If the backup is older than a replacement, `sync` lists the old conversation, frozen and without
entries, and not the new one. The client treats the new one as frozen: the next conversation for the
pair or the name continues the chat.

## 9. Messages

### 9.1 Content

The plaintext of an application message is:

```text
enum { text(1), action(2), (255) } ContentKind;

struct {
    uint8       version;             // 1
    uint64      sent_at;             // sender's clock, Unix milliseconds
    uint32      seen_count;          // section 9.3
    opaque      seen_head[32];
    ContentKind kind;
    opaque      body<V>;             // UTF-8, 1 to 16,384 bytes
} Content;
```

`text` is a chat message. `action` is a statement about the sender ("/me"). A client shows an
unknown kind as a message it cannot display.

The sender is the principal and device of the MLS sender leaf. Nothing in the content identifies the
sender.

### 9.2 Message identity

```text
message_hash = Hash("message", the complete MLSMessage)
MessageId    = first 16 bytes of message_hash
```

A sender recognizes its own message in the log by the hash and does not decrypt it.

### 9.3 Detecting a changed history

Every member keeps a running hash over the messages of the current epoch:

```text
head[0] = Hash("epoch", epoch_authenticator)
head[n] = Hash("chain", head[n-1] || message_hash of the n-th message)
```

Every message of the log counts, also the client's own and those that it cannot read or does not
show.

A sender puts the number of messages it has processed in this epoch, and the head at that number,
into each message. A receiver compares it with its own head at that number. A sender can only have
seen messages that stand before its own in the log, so a receiver always has the value. If the
values differ, or if the number is larger than what the receiver has seen, then the server has shown
different histories to the two devices, or the sender is lying. The client shows a warning that
names the sender. The message itself stays readable.

Clients keep the last 1,024 heads of the current epoch, the one with the number 0 included, and skip
the comparison for older ones. They also skip it for a message whose content they cannot read.

## 10. The client

### 10.1 Reading the log

A client processes entries strictly in order. For each entry, one database transaction contains the
changed MLS state, the decrypted message, the running hash and the new position. A crash therefore
either repeats an entry completely or not at all, and no secret is used twice.

- **commit**: If it is the client's own pending commit, merge that one. Otherwise process it, check
  section 6.3, discard an own pending commit, and merge.
- **left**: The leaves of the account have to go (section 6.8), unless a later entry ends the
  leaving (section 6.7).
- **message**: Decrypt it, or recognize the client's own message by its hash.
- **directory**: Fetch the account's roster and find leaves that are no longer certified.

The client has the roster of every account whose device it sees in a group. It fetches a roster when
it meets a new account, a leaf that its copy does not list, or a directory entry. After it has
joined a group, it fetches the rosters of everybody in it, because it has not read the directory
entries from before. It writes nothing until it has them.

If a commit cannot be processed, or the device's own MLS state is unusable, the device gives up that
state and joins again by external commit (section 6.6). It first waits a random time of up to
10 seconds, unless a Welcome waits for it. Each time the next commit cannot be processed either, it
doubles the longest wait, up to one hour. After a commit that it could process it starts at
10 seconds again. It waits in the same way if it cannot read the group that the server shows, or if
its join is refused as `invalid` or `limit`. The client shows whose commit it could not process, if
the signature of the commit proves it.

Whenever a device goes on reading a log at a later place than the one where it stopped, the client
shows a gap there, whatever the reason was.

A device that finds a conversation for the first time while it is at epoch 0 waits 5 seconds before
it joins it or shows the invitation, because the creator is probably about to add the device. A
Welcome that arrives in the meantime ends the wait. If a join is refused as `stale`, the device
repeats it at once with the new group. If it had waited a random time before, it first waits again.

If requests of a conversation are refused more than twice in a row, the client waits a random time
before the next one: up to one second first, doubled each time, up to ten minutes. A refusal that
ends what the client wanted, for example an invitation, does not count. After `not_found` it asks
nothing more about the conversation until it has called `sync`.

The server has failed if a commit breaks a rule of section 6.3 that the client checks, if the group
for an external commit fails a check of section 6.6, or if the last entry of a conversation that is
not frozen has a lower number than an entry the client has already processed, or the same number but
another epoch. The conversation is **broken**: the client stops reading it and reports it. Only if
the user says so, it joins again, or closes the conversation and creates a new one.

A message that cannot be decrypted, or that does not have the form of section 6.1, is reported as
such and skipped. The epoch continues.

Some messages never reach the log, for example because the server refused them. MLS numbers the
messages of a device in each epoch, so the next one shows how many are missing. A client skips up to
1,000 of them. After more lost messages in a row it cannot decrypt those of this device until the
epoch ends.

### 10.2 Sending

A client sends the messages of one conversation one after the other: others may be unable to decrypt
a message that stands in the log behind a later one of the same device. It encrypts a message,
stores the ciphertext together with the advanced MLS state, and only then sends it.

After each login, and whenever the answer to a message was lost or was `unavailable`, the client
reads the log to its end before it sends. If the message is not there and its epoch is still the
current one, the client sends the same bytes again. If it finds a message of its own device that its
database does not know, the database is an old copy, and the device joins again (section 10.1).

If the server answers `stale`, the epoch of the message has ended. The client reads the log up to
the commit that ended it. If the message is there, it was sent. Otherwise it never will be: the
client encrypts the text again for the current epoch. If the entries in question no longer exist,
the outcome stays unknown and the client reports that. Only the person decides whether such a
message is sent again.

### 10.3 Changing the group

The client stores what it wants to achieve ("invite this account", "remove this account") and
derives a commit from it. If another commit wins, it reads the log, checks whether the goal is still
open, and makes a new commit. If somebody leaves whom it wants to invite, that goal is over: only
the person can decide to invite them again. If the outcome of a commit is unknown, the log tells.

If the outcome of a `create` is unknown and `sync` does not list the conversation, or lists it as
frozen, the client creates the conversation again with a new ID: others may have used and closed the
first one.

If the outcome of an external commit is unknown, the device looks at the first entry that it can
read (`first` in `sync`). If that is its own commit, it has joined. Otherwise it joins again.

A client adds at most 16 devices with one commit, so that it always fits into one request. It adds
the rest with further commits.

### 10.4 Before a message is sent

The client does not encrypt a message for a conversation while

- the group contains a leaf that has to go (section 6.8; it removes the leaf first);
- the conversation is broken or frozen;
- it is a direct conversation and the other person has no device in the group (the message waits,
  and the client shows why); or
- the identity of a person needs confirmation (section 10.6).

### 10.5 Replacing without asking

The client replaces a frozen conversation by itself: a direct one when the user writes in it, and a
channel if the user is one of its admins, after a random time of up to 10 seconds. It does not do
that if the user has left the conversation or closed it, was removed from it, or has not accepted
the invitation to it yet. It takes the policy from the newest copy in its own database. After a
change of a root key the client replaces a conversation only when the user writes in it or asks for
it.

If the server answers `conflict`, the client does not try that again for a day, or until the server
is restored: another admin was faster, or the server does not know that the user is an admin. After
`forbidden` or `limit` the client creates the channel with the user alone and invites the others one
by one: somebody whom the policy names does not accept the user or has no room.

The client reads what is left of the old conversation before it uses the new one. A device that was
added to the old one but has not entered it does so with its Welcome. If it has no Welcome that it
can use, it only acknowledges the last entry, so that the server does not keep the old log for its
sake. The client remembers a conversation that it is done with until `sync` no longer lists it.

A new channel with the name of an old one continues it only if the device was added by an admin,
with the same root key, of the newest policy that the client knows of the old one. Otherwise the
client shows an invitation to a different channel.

### 10.6 When an identity changes

A client remembers the root fingerprint of every account it meets. If an account appears with
another one:

- In a direct conversation the client shows the change and sends nothing until the user accepts the
  new identity. The same holds for a channel if the user has verified the person and a device with
  the new root key is in the group.
- Otherwise it shows the change and continues.

An admin decides whether a participant with a new root key is invited again.

### 10.7 Keeping keys fresh

A device replaces its keys in a group with a commit without proposals. It does so soon after it
joined with a last-resort key package. Otherwise the first message after its last commit starts a
random time, between half of the interval and the whole interval: 7 days in groups of up to
32 devices, and 30 days in larger ones. In a group in which nobody writes, the keys stay.

## 11. The service

### 11.1 Framing

The server announces the service with the capability `agenc.ag/e2ee=1`. The value lists the versions
of the protocol, separated by commas; there is only `1`. The client requests the capability without
the value. After the registration all requests, answers and notices travel in one command:

```text
C: CONV <id> <total> <offset> :<data>
S: :<server> CONV <id> <total> <offset> :<data>
```

`id`, `total` and `offset` are decimal numbers without leading zeros. `data` is unpadded base64url.
An object of `total` bytes is sent as consecutive lines, each carrying 6,144 bytes except the last.
`offset` says how many bytes of the object stand in the lines before. A request of 10,000 bytes
takes two lines:

```text
C: CONV 1 10000 0 :<8,192 characters, which are 6,144 bytes>
C: CONV 1 10000 6144 :<5,142 characters, which are 3,856 bytes>
```

`total` is 1 to 655,360, and at most 16,384 for a request of a session without a device. The lines
of one object are not mixed with lines of another in the same direction; other commands may stand
between them. A `CONV` line has no message tags.

A client numbers its requests from 1 upwards without gaps, at most to 2^32 - 1, and may have 8 of
them unanswered. An answer carries the number of its request. The server carries out the requests of
a device one after the other and answers in this order. It does not start requests of a session that
has ended. Notices carry the number 0. While more than 1 MiB of complete requests wait, the server
reads nothing more from the connection.

A line that breaks these rules ends the connection, after the line
`ERROR :A CONV line is broken or out of turn` of the server. An unfinished object of which no line
arrives for 60 seconds ends it too, without a word. A request for which the server has no memory is
answered with `busy` when its turn comes. Before the end of the registration `CONV` is answered with
`451`, and without the capability with `421`. A client may switch the capability off and on again at
any time. It gets notices only while the capability is on, and it may finish a request that it has
begun.

The service is available to registered sessions that are bound to a device. Any other registered
session may use `link_open` and `link_get`, and a session with an account may use `get_rosters` for
its own account. Everything else is `forbidden`.

### 11.2 Requests and answers

```text
enum {
    get_rosters(1), put_roster(2), describe_accounts(3), find_account(4),
    find_channel(5), list_channels(6), link_open(7), link_get(8),
    put_packages(9), claim_packages(10), sync(11), create(12), commit(13),
    leave(14), send(15), fetch(16), download(17), acknowledge(18), close(19), (255)
} Operation;

struct { Operation operation; ...the arguments in section 11.4... } Request;

enum {
    ok(0), invalid(1), forbidden(2), not_found(3), stale(4), conflict(5),
    busy(6), limit(7), frozen(8), trimmed(9), unavailable(10), (255)
} Status;

struct {
    Status status;
    select (status) {
        case ok:      ...the result in section 11.4...
        case invalid: opaque reason<V>;          // printable ASCII, 0..255, for diagnosis
        case stale:   uint64 epoch; uint64 head;
        case busy:    uint32 retry_after;        // milliseconds
        case trimmed: uint64 first;              // oldest entry the device can read
        default:      struct {};
    };
} Answer;
```

| Status | Meaning |
| --- | --- |
| `invalid` | The request is malformed or breaks a rule. Repeating it is useless. |
| `forbidden` | The caller is not allowed to do this. |
| `not_found` | The object does not exist, or the caller may not know about it. |
| `stale` | The conversation is in another epoch, an added device is not certified any more, or the caller has not read who has left. |
| `conflict` | Another roster is installed, or the name or the ID is taken. |
| `busy` | A budget is used up, or the server has no room for this now. |
| `limit` | A size or count limit is reached. |
| `frozen` | The conversation is frozen. It was replaced or has to be (sections 6.9 and 8.4). |
| `trimmed` | The requested entries no longer exist, or the device may not read them. |
| `unavailable` | The server cannot do this now. The outcome is unknown. |

After `stale` the client reads the log, fetches the rosters and tries again. After `busy` and
`unavailable` it repeats the request later; section 10.2 says what it does first if the request was
a message. `unavailable` means that the coordinator cannot be reached, or that the server is
stopping or does not know the time. If the server cannot store a change, the answer is `limit` if
its database is full, and otherwise `busy`. A message that it wanted to store together with others
gets `busy` in both cases, and the next time it is stored alone. A request that cannot be decoded is
`invalid`, or `limit` if one of its lengths is too large.

Repeating a request that was already carried out has no further effect. The answer is the original
result, or a status that tells the client to look at the log. There are four exceptions:

- `claim_packages` hands out new packages each time.
- `put_packages` stores a one-time package again that was claimed in the meantime (section 7.1).
- `send` adds the message again, so the client looks at the log first (section 10.2).
- A second `leave` or `close` is answered with `not_found`.

### 11.3 Notices

```text
enum { entry(1), advanced(2), changed(3), (255) } NoticeKind;

struct {
    NoticeKind kind;
    select (kind) {
        case entry:    ConversationId conversation; LogEntry entry;
        case advanced: ConversationId conversation; uint64 head;
        case changed:  struct {};
    };
} Notice;
```

`entry` and `advanced` tell of a new log entry. They go to every connected device that reads the
conversation, except to the one that submitted the entry. The devices that a commit removes get that
commit too. Entries of more than 32,768 bytes are announced with `advanced`, and the client fetches
them.

`changed` says that something else changed for this device, or that notices may have been lost. The
client then calls `sync`, or `link_get` if it waits for a link. The reason is one of these:

- The account has a new roster, or the link of this session is approved.
- A conversation that names the account was created, or one in which it takes part was closed.
- A conversation that the device reads was replaced, or the server has lost its group.
- A commit has added or removed the device. Or it has brought the account into the conversation, as
  a participant or with the first device, or has taken it out of the policy.
- Another device of the account has left a conversation.

The device that caused the change does not get the notice, except after a new roster.

Notices only save time. The server may drop them at any point, and a client that never receives one
still learns everything through `sync` and `fetch`. If more than 64 notices or 262,144 bytes of them
wait for a connection, one `changed` takes the place of all. A client that receives an entry which
is not the next one fetches the missing ones. It calls `sync` once an hour in case the last notice
was lost.

### 11.4 Operations

An operation without a result returns nothing after the status `ok`.

`get_rosters { Known accounts<V>; }` with `{ AccountId account; uint64 known; }` asks for 1 to 100
rosters. `known` is the number of the roster that the client holds, or 0 if it holds none, even if
it remembers a number. The result is `{ RosterEntry entries<V>; }`, one entry for each account in
the order of the request. If not all fit, the last ones are missing, and the client asks again for
them.

```text
enum { none(0), unchanged(1), roster(2), (255) } RosterResult;

struct {
    RosterResult result;
    select (result) {
        case roster: opaque roster<V>;
        default:     struct {};
    };
} RosterEntry;
```

`unchanged` means that the number equals `known`. `none` means that the account has no roster or
that the caller may not see it. A caller sees its own roster, those of accounts that accept it, and
those of accounts in conversations whose policy admits it.

`put_roster { opaque roster<V>; uint64 replaces; LinkApproved approved<V>; }` installs a roster
(section 3.3). `replaces` is the number of the roster from which the client made this one. If the
server holds another one or none, the answer is `conflict`: another device of the account was
faster, and the client starts again from its roster. Otherwise a device that knows only an old
roster could bring back a device that was just removed. The answer is also `conflict` if there was
another roster with this or a higher number, `not_found` if the account does not exist, and
`invalid` if the roster breaks another rule of section 3.3.

A client that only delivers a roster which the server may have lost (section 8.4) sends 0.

`approved` is empty or holds one
`{ opaque link_id[16]; opaque sealed_root[1200]; opaque approval_mac[32]; }` (section 5). If the
link does not exist, the answer is `not_found` and nothing is installed. Sending the installed
roster again succeeds, whatever `replaces` says, and an approval that comes with it counts.

`describe_accounts { AccountId accounts<V>; }` returns `{ Description descriptions<V>; }` for 1 to
100 accounts, in the order of the request, with `{ opaque label<V>; opaque nickname<V>; }`, at most
32 bytes each: the public label of the account and one nickname. This is a nickname that it has
reserved, if possible one that it uses at the moment, or else that of its oldest session. Both are
empty if there is none or if the caller may not see the roster of the account. The names come from
the server and prove nothing.

`find_account { opaque nickname<V>; }` returns `{ AccountId account; }` for the account that uses or
reserved the nickname. It answers `not_found` also if the account does not accept the caller.

`find_channel { opaque name<V>; }` returns a `ChannelInfo`. The name is the canonical one
(section 6.2). For an unlisted channel the answer is `not_found` unless the policy admits the
caller.

`list_channels { opaque after<V>; }` returns `{ ChannelInfo channels<V>; uint8 more; }`: the listed
channels with a name after this one, sorted by the bytes of their names, at most 100. `more` is 1 if
others follow. The first request has an empty `after`.

```text
struct {
    ConversationId conversation;
    opaque         name<V>;
    opaque         topic<V>;
    JoinRule       join;
    uint32         accounts;         // accounts with a device in the group
} ChannelInfo;
```

`link_open { opaque link_id[16]; LinkRequest request; opaque request_mac[32]; }` opens a link.
Sending the same request again keeps the link, also if it is approved by then, and starts its
15 minutes again; the notice then goes to the session that sent it last. Another request for the ID
of an open link is answered with `conflict`. A session has at most one open link; a new one takes
the place of the one before. If 1,024 links are open, the answer is `limit`.

`link_get { opaque link_id[16]; }` returns the link:

```text
struct {
    LinkRequest request;
    opaque      request_mac[32];
    uint8       approved;
    select (approved) {
        case 0: struct {};
        case 1: LinkApproval approval; opaque approval_mac[32]; opaque roster<V>;
    };
} Link;
```

`put_packages { opaque last_resort<V>; Package one_time<V>; }` with `opaque Package<V>` stores key
packages (section 7.1), each an `MLSMessage(KeyPackage)`. `last_resort` is empty or replaces the
stored one. There are at most 32 others. Packages that are already stored are ignored.

`claim_packages { ConversationId conversation; AccountId account; }` returns
`{ Claimed packages<V>; }` with `{ DeviceId device; opaque package<V>; }` for each device of the
account that has a key package and no leaf in the group, in the order of their IDs (section 7.2).

`sync {}` returns the state of the device:

```text
enum { member(1), linked(2), invited(3), (255) } Standing;

struct {
    ConversationId conversation;
    uint64         epoch;
    uint64         head;             // number of the last entry, 0 if none
    uint64         first;            // oldest entry that a member can read, 0 for others
    uint8          frozen;           // 0 or 1
    uint8          welcome;          // 1 if a Welcome waits for the device
    Standing       standing;
} ConversationState;

struct {
    uint64            roster_number;
    uint16            one_time;      // unclaimed one-time packages
    uint64            last_resort;   // expiry of the last-resort package, Unix seconds, or 0
    ConversationState conversations<V>;   // sorted by ID
} SyncResult;
```

- `member`: the device is in the group. If the client has no state for the conversation, it joins by
  Welcome if there is one that it can open, and otherwise by external commit. If there is no entry
  that it can read, `first` is `head + 1`.
- `linked`: another device of the account is in the group. The device joins by external commit.
- `invited`: the policy names the account, and none of its devices is in the group. The device joins
  a direct conversation, and asks the user in case of a channel. If the policy names an older root
  key of the account, the device cannot join (section 6.9).

A conversation that is missing from the list was closed or lost in a restore, or the account no
longer takes part. A conversation that was replaced is listed for devices that were in its group as
long as entries are left, at most 1,024 of them. If a frozen conversation has no entries left,
`epoch`, `head` and `first` are 0.

`create { opaque group_info<V>; opaque ratchet_tree<V>; }` creates a conversation (section 6.4) or
replaces one (section 6.9). The result is `{ ConversationId conversation; }`: the new ID, or the ID
of the direct conversation that already exists.

`commit { ConversationId conversation; uint64 after; opaque commit<V>; opaque group_info<V>;
opaque welcome<V>; }` submits a commit (section 6.5), including external commits. `after` is the
number of the last entry that the device has read. A device that joins gives the number of the group
that it has downloaded. `welcome` is empty if the commit adds nobody.

`send { ConversationId conversation; opaque message<V>; }` submits a message (section 8.2). The
result of `commit` and `send` is `{ uint64 sequence; uint64 accepted_at; }`.

`leave { ConversationId conversation; }` leaves a channel or declines an invitation to it
(section 6.7).

`fetch { ConversationId conversation; uint64 after; }` returns
`{ LogEntry entries<V>; uint64 head; }`: the entries that follow `after`, as many as fit into one
answer and at least one if there is any. A device that is not in the group gets `not_found`.

`download { ConversationId conversation; Item item; uint64 offset; }` reads one part of a larger
object. `Item` is `welcome(1)` for the Welcome of this device or `group(2)` for the current group.
The result is `{ uint64 epoch; uint32 total; opaque part<V>; }`. The parts have 262,144 bytes except
the last. If `epoch` changes between two parts, the client starts again. At or behind the end of the
object the part is empty. If no Welcome waits for the device, or if it may not have the group
(section 6.6), the answer is `not_found`. It is `frozen` for the group of a frozen conversation. The
parts form one of:

```text
struct {
    uint64 sequence;                 // the commit that added the device
    opaque welcome<V>;
    opaque ratchet_tree<V>;
} WelcomeObject;

struct {
    uint64 sequence;                 // the commit that created the epoch, or 0
    opaque group_info<V>;
    opaque ratchet_tree<V>;
} GroupObject;
```

In all requests and objects `commit`, `group_info` and `welcome` are `MLSMessage`s, and
`ratchet_tree` is the content of the extension of that name in RFC 9420
(`optional<Node> ratchet_tree<V>`). A ratchet tree has at most 4,194,304 bytes.

`acknowledge { Position positions<V>; }` with `{ ConversationId conversation; uint64 sequence; }`
tells the server that the device has processed all entries up to `sequence`. It only affects
retention. The server ignores conversations that the device does not read. A client sends it after
16 entries, 10 seconds after it has read something, and before it disconnects.

`close { ConversationId conversation; }` closes a conversation (section 6.10).

### 11.5 Limits

The numbers are in `crates/agenc-relay-conversations/src/limits.rs`, in this order.

| Limit | Value |
| --- | ---: |
| Object on a client connection | 655,360 bytes |
| Request of a session without a device | 16,384 bytes |
| Call or notice between two relays (section 12) | 720,896 bytes |
| Data in one line | 6,144 bytes |
| Entry in a notice | 32,768 bytes |
| Object that is downloaded in parts | 4,849,664 bytes |
| Part of a download | 262,144 bytes |
| Accounts in a request, channels in an answer | 100 |
| Nickname, label of an account | 32 bytes |
| Reason of `invalid` | 255 bytes |
| Unanswered requests of a connection | 8 |
| Wait for the next line of an object | 60 seconds |
| Devices of an account | 16 |
| Name of a device | 32 bytes |
| Roster | 7,105 bytes |
| Number of a roster ahead of the server's clock | 60,000 milliseconds |
| Challenge of a device login | 60 seconds |
| Link | 900 seconds |
| Open links of a server | 1,024 |
| Devices in a conversation | 256 |
| Participants of a channel | 256 |
| Bans of a channel | 256 |
| Name of a channel, with the `#` | 64 bytes |
| Topic of a channel | 390 bytes |
| Conversations of an account, without replaced ones | 1,024 |
| Accounts remembered from replaced conversations | 1,024 |
| Devices that a client adds with one commit | 16 |
| Ratchet tree | 4,194,304 bytes |
| Key package | 16,384 bytes |
| One-time key packages of a device | 32 |
| Lifetime of a key package | 7,257,600 seconds |
| Claims of one-time key packages of an account in an hour | 32 |
| Body of a message | 16,384 bytes |
| Encrypted message | 20,480 bytes |
| Step in the length of a ciphertext | 256 bytes |
| Heads of an epoch that a client keeps | 1,024 |
| Lost messages of a device in a row that a client skips | 1,000 |
| Budget of an account | 600 units |
| Budget of an account, refill in a second | 20 units |
| Budget of a session without an account | 30 units |
| Budget of a session without an account, refill in a second | 1 unit |
| Commits of a member at once | 10 |
| Time until a member may commit once more | 30 seconds |
| Bytes read from a session in a second | 262,144 bytes |
| Bytes read from a session at once | 2,097,152 bytes |

**Storage.** The operator sets how long entries are kept, and how much one conversation and all of
them may store ([configuration.md](configuration.md)). A conversation counts 4,096 bytes; each of
its entries, groups and Welcomes counts its length and 128 bytes more. A key package counts 16,512
bytes towards the limit of the whole server. If there is no room, the answer to `create`, `commit`
and `put_packages` is `limit`. Messages are still taken, and the oldest entries go (section 8.3).
The memory for what the server knows of all conversations has a limit too. When it is reached, the
answer to `create` is `limit`, and to every `commit` with which a conversation needs more.

**Requests.** Each account has a budget of units, and so does a session without an account. A
request costs 1 unit for each started 32,768 bytes of its answer. `claim_packages` costs at least
10, `create`, `commit` and `put_roster` at least 20, and `get_rosters` and `describe_accounts` at
least 1 for each started 10 accounts that they name. If the budget does not hold this least price,
the answer is `busy`. A long answer can take the budget below zero.

**Commits and messages.** The limit for commits is for accounts that are not admins, in each
channel. Only accepted commits count, those with which devices join included. The lines of `CONV` do
not count as chat commands, but every message counts towards the limits of the plain chat for the
messages of an account and, in a channel, for the messages to a channel.

**Reading.** While the capability is on, everything that a session sends counts towards the bytes
that the server reads from it. If it sends more, the server reads more slowly, and the client's own
chat lines wait behind its uploads. So a client paces large requests itself: 2 MiB at once, then
256 KiB in a second. A request of 655,360 bytes takes about 876,000 bytes of lines.

Sessions of devices do not count towards the limit of sessions per account.

## 12. Several servers

In a network with a coordinator and edges, only the coordinator keeps rosters, key packages and
conversations. An edge passes complete requests to the coordinator and answers back, and keeps
nothing. A single node does the same work without the detour.

On the link between edge and coordinator the objects use the framing of section 11.1, with a word
before the number:

```text
E: :<edge> CONV CALL <number> <total> <offset> :<data>
C: :<coordinator> CONV RETURN <number> <total> <offset> :<data>
C: :<coordinator> CONV NOTIFY 0 <total> <offset> :<data>
```

A **call** is the request of one client. The edge gives it a number: it counts from 1 on each link,
begins again after 2^32 - 1, and leaves out the numbers of calls that have no answer yet. The
**return** with the same number has the answer to the client, an `Answer`. Returns come in any
order, and none comes for a session that has ended. A **notice** names the sessions that get it.

```text
struct {                              // edge to coordinator, CONV CALL
    UserId user;                      // the session of the client
    opaque request<V>;                // a Request
} Call;

struct {                              // coordinator to edge, CONV NOTIFY
    UserId users<V>;                  // empty means all device sessions
    opaque notice<V>;                 // a Notice
} Notify;
```

A return has at most 655,360 bytes, like every object on a client connection. A call or a notice may
have 65,536 more.

The coordinator takes the account and the device from its own record of the session, never from the
edge. If an edge names a session that belongs to another relay, the coordinator ends the link.
Nothing on this path is stored or repeated by the servers.

If a relay has no memory for an object, only this object is lost, and the client learns of it. For a
request the answer is `busy`. If the answer is lost, the edge sends `unavailable` instead, as the
request was carried out. If a notice is lost, the edge sends `changed` to all its device sessions.
When a link breaks, the edge answers open requests with `unavailable`. When the link is back, it
sends `changed` to all its device sessions.

An edge passes the messages of a device login (section 4) to the coordinator with the federation
request `login`, like those of the other two mechanisms, and adds the channel binding of the
connection. The coordinator remembers which connection of the edge has logged in, and the edge then
opens the session for it.

## 13. Security considerations

- **First contact.** A malicious server can present a wrong root key for an account that a client
  has never met. Comparing safety numbers detects this. In an invited channel, members rely on the
  admin who added a person.
- **Withheld rosters.** A malicious server can withhold a newer roster and so keep an unlinked
  device looking valid for others. The devices of the affected account know their own roster and
  remove the leaf when they read the log.
- **A stolen device** holds the root key of the account. Unlinking the device ends its access, but
  whoever has copied the key can sign new rosters until the root key is replaced (section 3.4).
- **Joining an old group.** A malicious server can show a joining device an older state of a group,
  for example one that still contains a removed member. The device cannot notice this by itself
  unless it remembers a later epoch. Messages from members in the current epoch cannot be decrypted
  then, and the member list shows who can read.
- **Joining with the help of a dishonest member.** The state that a joining device sees is signed by
  one member. If this member works together with the server, the two can also show a policy and a
  list of members that never existed. They cannot speak for other people in that group, because the
  root key of each account has signed the leaf keys of its devices.
- **Leaf signatures** are ML-DSA-44 only. Whoever breaks ML-DSA could forge messages and membership
  changes of a member, but could not read anything by that alone. Credentials, rosters and logins
  also need Ed25519 to be broken.
- **Last-resort key packages.** The first messages to a device that was added with one have weaker
  forward secrecy until its next commit.
- **A poisonous commit** (section 6.5) makes the devices that cannot process it join again. They
  miss the messages between that commit and their return. A member can cause the same for one device
  with a message that seems to come from that device.
- **Traffic analysis.** Padding hides the length of a message only up to 256 bytes. Times, sizes and
  participants are visible to the server.
- **Server compromise.** An attacker who controls the coordinator gains what section 1.1 lists and
  nothing else.

## 14. Example

Alice writes to Bob for the first time. Bob is offline.

1. `find_account` turns Bob's nickname into his account, `get_rosters` returns his roster. Alice's
   client remembers Bob's root fingerprint.
2. `create` makes a direct conversation with Alice's device as the only member.
3. `claim_packages` returns one key package for each of Bob's devices, and one for Alice's other
   device.
4. `commit` adds these devices. It is entry 1 of the log.
5. `send` delivers the first message. It is entry 2.

Bob's phone connects the next day.

6. `sync` lists a conversation for which a Welcome waits.
7. `download` returns the Welcome and the tree. The phone joins the group after entry 1, checks the
   policy, the credentials and Alice's roster, and shows who is writing.
8. `fetch` returns entry 2. The phone decrypts it, stores it and acknowledges it.

Bob's laptop, linked last week and offline since, does the same later. If it stays away for more
than 30 days, it joins by itself and shows that messages are missing.
