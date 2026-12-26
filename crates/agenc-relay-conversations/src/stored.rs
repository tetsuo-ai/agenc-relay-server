//! What a relay stores of its conversations and of the key packages of its devices.
//!
//! No client ever sees these structures. They are here because they consist of the structures of
//! this crate and are encoded like them.
//!
//! | Structure | Contents | In a backup |
//! | --- | --- | --- |
//! | [`StoredConversation`] | what the conversation is and which accounts take part | yes |
//! | [`StoredMembers`] | the devices in the group and how far they have read | no |
//! | [`StoredLog`] | what is kept of the log and of the group | no |
//! | [`StoredLastResort`] | the last-resort key package of a device | yes |
//! | [`StoredPackages`] | the list of its one-time key packages | no |
//!
//! The log entries, the groups, the Welcomes and the one-time key packages have a row each and are
//! stored as they came.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};

use agenc_relay_types::AccountId;
use tls_codec::{Error as CodecError, TlsDeserialize, TlsSerialize, TlsSize};

use crate::encoding::{
    Bytes, Encoded, EncodingError, Follows, List, OpaqueList, OrderedList, Version, at_most_one,
};
use crate::hash::{first_half, hash};
use crate::identity::Device;
use crate::limits::{
    MAX_CONVERSATION_DEVICES, MAX_EARLIER_ACCOUNTS, MAX_KEY_PACKAGE_BYTES, MAX_ONE_TIME_PACKAGES,
    MAX_PARTICIPANTS,
};
use crate::policy::ConversationPolicy;
use crate::service::{Event, LogEntry};

/// Bytes that a row takes up besides its content, for the limits of section 11.5.
pub const ROW_BYTES: u64 = 128;
/// Bytes that count for a conversation besides its rows: what the relay remembers of it.
pub const CONVERSATION_BYTES: u64 = 4_096;
/// Parts into which the retention time divides a log.
const SEGMENTS: u64 = 32;
/// Limit of the lists in a log row. They are short in any case.
const ANY: usize = 1_024;
/// No epoch, entry, time or length can be larger than this, so that sums do not overflow.
const MAX_NUMBER: u64 = 1 << 50;
/// Accounts that can have left: those that the policy names or that have a device in the group.
const MAX_LEFT: usize = MAX_PARTICIPANTS + MAX_CONVERSATION_DEVICES;

/// How a conversation stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum Phase {
    /// It goes on.
    Open = 1,
    /// It cannot go on and has to be replaced.
    Frozen = 2,
    /// Another conversation has taken its place. What is left of the log can still be read.
    Replaced = 3,
}

/// What a conversation is and who takes part.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct StoredConversation {
    version: Version<1>,
    /// How it stands.
    pub phase: Phase,
    /// The policy of the current epoch.
    pub policy: ConversationPolicy,
    /// The accounts that have a device in the group.
    #[tls_codec(with = "Accounts::<MAX_CONVERSATION_DEVICES>")]
    pub present: BTreeSet<AccountId>,
    /// The accounts that have left and not come back.
    #[tls_codec(with = "Accounts::<MAX_LEFT>")]
    pub left: BTreeSet<AccountId>,
    /// The number of the last entry that says of an account that it has left, or 0.
    pub left_at: u64,
    /// The accounts that took part in the conversations that this one has replaced, without those
    /// that have left since then.
    #[tls_codec(with = "Accounts::<MAX_EARLIER_ACCOUNTS>")]
    pub before: BTreeSet<AccountId>,
}

impl StoredConversation {
    /// A new conversation, whose creator is alone in the group, perhaps in the place of another
    /// one. Whoever has left that one stays away, also if the new policy names them.
    #[must_use]
    pub fn new(policy: ConversationPolicy, creator: AccountId, replaced: Option<&Self>) -> Self {
        let mut left = replaced.map_or_else(BTreeSet::new, |old| old.left.clone());
        left.remove(&creator);
        Self {
            version: Version,
            phase: Phase::Open,
            policy,
            present: BTreeSet::from([creator]),
            left,
            left_at: 0,
            before: replaced.map_or_else(BTreeSet::new, Self::accounts_before_next),
        }
    }

    /// The accounts that take part: those that the policy names or that have a device in the
    /// group, without those that have left.
    #[must_use]
    pub fn accounts(&self) -> BTreeSet<AccountId> {
        let named = self.policy.principals();
        let mut accounts: BTreeSet<_> = named.iter().map(|principal| principal.account).collect();
        accounts.extend(&self.present);
        accounts.retain(|account| !self.left.contains(account));
        accounts
    }

    /// The accounts that a conversation which replaces this one remembers: those that take part,
    /// and as many of the earlier ones as there is room for.
    fn accounts_before_next(&self) -> BTreeSet<AccountId> {
        let mut accounts = self.accounts();
        let room = MAX_EARLIER_ACCOUNTS.saturating_sub(accounts.len());
        let earlier = self.before.difference(&accounts).take(room);
        let earlier: Vec<_> = earlier.copied().collect();
        accounts.extend(earlier);
        accounts
    }

    /// Whether this account takes part.
    #[must_use]
    pub fn has(&self, account: AccountId) -> bool {
        !self.left.contains(&account)
            && (self.present.contains(&account) || self.policy.named(account).is_some())
    }

    /// An account leaves. From now on it has to accept whoever wants to have it back. `entry` is
    /// the number of the entry that says so, if there is one.
    pub fn leave(&mut self, account: AccountId, entry: Option<u64>) {
        self.left.insert(account);
        self.left_at = entry.unwrap_or(self.left_at);
        self.before.remove(&account);
    }

    /// Goes on with the policy and the accounts of the next epoch. Those in `back` have joined, or
    /// they were named or added: they have not left any more.
    pub fn go_on(
        &mut self,
        policy: ConversationPolicy,
        present: BTreeSet<AccountId>,
        back: impl IntoIterator<Item = AccountId>,
    ) {
        for account in back {
            self.left.remove(&account);
        }
        self.left
            .retain(|account| policy.named(*account).is_some() || present.contains(account));
        self.policy = policy;
        self.present = present;
    }
}

impl Encoded for StoredConversation {
    const MAX_BYTES: usize = 128 * 1_024;

    fn decode(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(EncodingError::Limit);
        }
        let row: Self = tls_codec::Deserialize::tls_deserialize_exact(bytes)?;
        row.policy
            .validate()
            .map_err(|_| EncodingError::Malformed)?;
        Ok(row)
    }
}

/// A device in a group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    /// The commit with which it joined, or 0 for the creator.
    pub joined: u64,
    /// It has processed the entries up to this number.
    pub acknowledged: u64,
}

impl Member {
    /// A device that joins with this commit.
    #[must_use]
    pub const fn new(joined: u64) -> Self {
        Self {
            joined,
            acknowledged: 0,
        }
    }

    /// The first entry that the device can read.
    #[must_use]
    pub fn first(&self) -> u64 {
        self.joined.max(1)
    }

    /// The entries up to this number are of no use to the device.
    #[must_use]
    pub fn done(&self) -> u64 {
        self.acknowledged.max(self.joined.saturating_sub(1))
    }

    /// Whether the device has joined with this commit and not processed it yet. If the commit has
    /// a Welcome, the device needs it.
    #[must_use]
    pub const fn waits_for(&self, commit: u64) -> bool {
        self.joined == commit && self.acknowledged < commit
    }
}

/// The devices in a group.
#[derive(Clone, Debug, Default, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct StoredMembers {
    version: Version<1>,
    /// Each of them once.
    #[tls_codec(with = "members")]
    pub devices: BTreeMap<Device, Member>,
}

impl StoredMembers {
    /// The accounts to which the devices belong.
    #[must_use]
    pub fn accounts(&self) -> BTreeSet<AccountId> {
        let devices = self.devices.keys();
        devices.map(|device| device.principal.account).collect()
    }
}

impl Encoded for StoredMembers {
    const MAX_BYTES: usize = 32 * 1_024;
}

/// Entries of a log that were accepted at about the same time.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Segment {
    /// The number of the first entry.
    pub first: u64,
    /// When it was accepted, in Unix milliseconds.
    pub started_at: u64,
    /// When the last entry was accepted.
    pub ended_at: u64,
    /// Bytes of the rows. Only an estimate once some of the entries are deleted.
    pub bytes: u64,
}

impl Follows for Segment {
    fn follows(&self, previous: &Self) -> bool {
        previous.first < self.first && previous.ended_at <= self.started_at
    }
}

/// What is stored of a commit besides its entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct EpochRows {
    /// The number of the commit, or 0 for the first epoch.
    pub sequence: u64,
    /// The epoch that it started.
    pub epoch: u64,
    /// Length of the encoded [`GroupObject`](crate::service::GroupObject).
    pub group: u64,
    /// Length of the Welcome, or 0 if nobody needs one.
    pub welcome: u64,
}

impl EpochRows {
    fn bytes(&self) -> u64 {
        let welcome = match self.welcome {
            0 => 0,
            length => length + ROW_BYTES,
        };
        self.group + ROW_BYTES + welcome
    }

    /// Whether this commit comes before another one.
    const fn precedes(&self, next: &Self) -> bool {
        self.sequence < next.sequence && self.epoch < next.epoch
    }
}

/// What is kept of a log and of its group.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct StoredLog {
    version: Version<1>,
    epoch: u64,
    head: u64,
    accepted_at: u64,
    /// The rows of the entries before this number are deleted. Those from here to the
    /// [first](Self::first) entry are still to be deleted.
    pub oldest: u64,
    #[tls_codec(with = "OrderedList::<ANY>")]
    segments: Vec<Segment>,
    #[tls_codec(with = "at_most_one")]
    group: Option<EpochRows>,
    /// Earlier commits with a Welcome that a device still needs.
    #[tls_codec(with = "List::<0, ANY>")]
    earlier: Vec<EpochRows>,
}

impl StoredLog {
    /// An empty log. `group` is the length of the encoded first group.
    #[must_use]
    pub fn new(now: u64, group: usize) -> Self {
        Self {
            version: Version,
            epoch: 0,
            head: 0,
            accepted_at: now,
            oldest: 1,
            segments: Vec::new(),
            group: Some(EpochRows {
                sequence: 0,
                epoch: 0,
                group: length(group),
                welcome: 0,
            }),
            earlier: Vec::new(),
        }
    }

    /// The current epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The number of the last entry, 0 if there was none.
    #[must_use]
    pub const fn head(&self) -> u64 {
        self.head
    }

    /// The number of the oldest entry that can be read. It is one behind the last if there is none.
    #[must_use]
    pub fn first(&self) -> u64 {
        self.segments.first().map_or(self.head + 1, |one| one.first)
    }

    /// Whether there is no entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.segments.is_empty()
    }

    /// Whether rows of entries are left that cannot be read any more.
    #[must_use]
    pub fn has_old_rows(&self) -> bool {
        self.oldest < self.first()
    }

    /// What is stored of the current group. A conversation that cannot go on has none.
    #[must_use]
    pub const fn group(&self) -> Option<&EpochRows> {
        self.group.as_ref()
    }

    /// What is stored of all commits besides their entries.
    pub fn epochs(&self) -> impl Iterator<Item = &EpochRows> {
        self.earlier.iter().chain(&self.group)
    }

    /// Bytes that count towards the limits.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        let entries: u64 = self.segments.iter().map(|segment| segment.bytes).sum();
        let epochs: u64 = self.epochs().map(EpochRows::bytes).sum();
        CONVERSATION_BYTES + entries + epochs
    }

    /// Adds an entry and returns it with its encoding, which is its row. `now` is the time in Unix
    /// milliseconds; in a log it never goes back. `retention` says for how many milliseconds the
    /// entries are kept.
    pub fn append(
        &mut self,
        now: u64,
        event: Event,
        retention: u64,
    ) -> Result<(LogEntry, Vec<u8>), EncodingError> {
        let entry = LogEntry {
            sequence: self.head + 1,
            accepted_at: now.max(self.accepted_at),
            event,
        };
        let row = entry.encode()?;
        self.head = entry.sequence;
        self.accepted_at = entry.accepted_at;
        let bytes = row_bytes(row.len());
        match self.segments.last_mut() {
            Some(last) if self.accepted_at - last.started_at <= retention / SEGMENTS => {
                last.ended_at = self.accepted_at;
                last.bytes += bytes;
            }
            _ => self.segments.push(Segment {
                first: self.head,
                started_at: self.accepted_at,
                ended_at: self.accepted_at,
                bytes,
            }),
        }
        Ok((entry, row))
    }

    /// The last entry was a commit, which has started this epoch. `group` and `welcome` are the
    /// lengths of its other rows.
    pub fn advance(&mut self, epoch: u64, group: usize, welcome: usize) {
        self.epoch = epoch;
        let next = EpochRows {
            sequence: self.head,
            epoch,
            group: length(group),
            welcome: length(welcome),
        };
        self.end();
        self.group = Some(next);
    }

    /// The current group is over. What is stored of it stays only if a device needs the Welcome.
    pub fn end(&mut self) {
        let group = self.group.take();
        self.earlier.extend(group.filter(|group| group.welcome > 0));
    }

    /// Forgets the Welcomes that no device needs, and the groups that go with them.
    pub fn forget_welcomes(&mut self, is_needed: impl Fn(u64) -> bool) {
        for epoch in self.earlier.iter_mut().chain(&mut self.group) {
            if !is_needed(epoch.sequence) {
                epoch.welcome = 0;
            }
        }
        self.earlier.retain(|epoch| epoch.welcome > 0);
    }

    /// Deletes the entries before this number, together with what belongs to the commits among
    /// them.
    pub fn trim(&mut self, first: u64) {
        let segments = 0..self.segments.len();
        let over = segments.take_while(|index| self.end_of(*index) <= first);
        let over = over.count();
        self.segments.drain(..over);
        let end = self.end_of(0);
        if let Some(segment) = self.segments.first_mut()
            && segment.first < first
        {
            segment.bytes = share(segment.bytes, end - first, end - segment.first);
            segment.first = first;
        }
        self.forget_welcomes_before(first);
    }

    /// The number of the oldest entry that has to be kept if entries are kept for `retention`
    /// milliseconds. Entries that were accepted at about the same time go together.
    #[must_use]
    pub fn first_after(&self, now: u64, retention: u64) -> u64 {
        let is_old = |segment: &&Segment| now.saturating_sub(segment.ended_at) > retention;
        match self.segments.iter().take_while(is_old).count() {
            0 => self.first(),
            old => self.end_of(old - 1),
        }
    }

    /// Deletes the oldest entries until at most `limit` bytes are left, or no entry.
    pub fn trim_to(&mut self, limit: u64) {
        while let Some(segment) = self.segments.first()
            && let excess = self.bytes().saturating_sub(limit)
            && excess > 0
        {
            let end = self.end_of(0);
            let entries = share(end - segment.first, excess, segment.bytes) + 1;
            let first = end.min(segment.first + entries);
            // Perhaps it is enough if the oldest Welcome goes with its commit.
            let commit = self.epochs().find(|epoch| epoch.welcome > 0);
            let commit = commit.map_or(first, |epoch| epoch.sequence + 1);
            self.trim(commit.min(first));
        }
    }

    /// The number behind the last entry of a segment.
    fn end_of(&self, index: usize) -> u64 {
        let next = self.segments.get(index + 1);
        next.map_or(self.head + 1, |next| next.first)
    }

    fn forget_welcomes_before(&mut self, first: u64) {
        self.forget_welcomes(|commit| commit >= first);
    }

    /// Whether the numbers fit together.
    fn is_consistent(&self) -> bool {
        let mut segments = self.segments.iter().enumerate();
        let last = self.segments.last();
        let mut commits = self.epochs();
        let bytes = self.segments.iter().map(|segment| segment.bytes);
        let lengths = self.epochs().flat_map(|epoch| [epoch.group, epoch.welcome]);
        let numbers = [self.epoch, self.head, self.accepted_at];
        let mut numbers = numbers.into_iter().chain(bytes).chain(lengths);
        numbers.all(|number| number <= MAX_NUMBER)
            && (1..=self.first()).contains(&self.oldest)
            && last.is_none_or(|last| last.first <= self.head && last.ended_at == self.accepted_at)
            && segments.all(|(index, segment)| {
                let entries = self.end_of(index) - segment.first;
                segment.started_at <= segment.ended_at && segment.bytes >= entries * ROW_BYTES
            })
            && commits.all(|commit| commit.sequence <= self.head && commit.epoch <= self.epoch)
            && self.epochs().is_sorted_by(|one, next| one.precedes(next))
    }
}

impl Encoded for StoredLog {
    const MAX_BYTES: usize = 64 * 1_024;

    fn decode(bytes: &[u8]) -> Result<Self, EncodingError> {
        if bytes.len() > Self::MAX_BYTES {
            return Err(EncodingError::Limit);
        }
        let log: Self = tls_codec::Deserialize::tls_deserialize_exact(bytes)?;
        if log.is_consistent() {
            Ok(log)
        } else {
            Err(EncodingError::Malformed)
        }
    }
}

/// The last-resort key package of a device.
#[derive(Clone, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct StoredLastResort {
    version: Version<1>,
    /// The Unix second until which it can be used.
    pub expires_at: u64,
    /// The key package.
    #[tls_codec(with = "Bytes::<1, MAX_KEY_PACKAGE_BYTES>")]
    pub package: Vec<u8>,
}

impl StoredLastResort {
    /// A key package that expires in this second.
    #[must_use]
    pub const fn new(expires_at: u64, package: Vec<u8>) -> Self {
        Self {
            version: Version,
            expires_at,
            package,
        }
    }
}

impl Encoded for StoredLastResort {
    const MAX_BYTES: usize = MAX_KEY_PACKAGE_BYTES + 16;
}

/// A one-time key package of a device.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct PackageEntry {
    /// The [`package_hash`] of the key package.
    pub hash: [u8; 16],
    /// The Unix second until which it can be used.
    pub expires_at: u64,
}

/// The one-time key packages of a device, the oldest first.
#[derive(Clone, Debug, Default, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct StoredPackages {
    version: Version<1>,
    /// Each of them once.
    #[tls_codec(with = "List::<0, MAX_ONE_TIME_PACKAGES>")]
    pub packages: Vec<PackageEntry>,
}

impl Encoded for StoredPackages {
    const MAX_BYTES: usize = 1_024;
}

/// Names a stored key package.
#[must_use]
pub fn package_hash(package: &[u8]) -> [u8; 16] {
    first_half(&hash("stored key package", &[package]))
}

/// What a row with content of this length counts.
#[must_use]
pub fn row_bytes(content: usize) -> u64 {
    length(content) + ROW_BYTES
}

fn length(bytes: usize) -> u64 {
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// `amount * part / whole`, rounded down.
fn share(amount: u64, part: u64, whole: u64) -> u64 {
    let share = u128::from(amount) * u128::from(part) / u128::from(whole.max(1));
    u64::try_from(share).unwrap_or(u64::MAX)
}

/// A sorted list of accounts.
struct Accounts<const MAX: usize>;

impl<const MAX: usize> Accounts<MAX> {
    fn tls_serialized_len(accounts: &BTreeSet<AccountId>) -> usize {
        OpaqueList::<0, MAX>::tls_serialized_len(&Self::list(accounts))
    }

    fn tls_serialize<W: Write>(
        accounts: &BTreeSet<AccountId>,
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        OpaqueList::<0, MAX>::tls_serialize(&Self::list(accounts), writer)
    }

    fn tls_deserialize<R: Read>(reader: &mut R) -> Result<BTreeSet<AccountId>, CodecError> {
        let list: Vec<AccountId> = OpaqueList::<0, MAX>::tls_deserialize(reader)?;
        if list.is_sorted_by(|one, next| one < next) {
            Ok(list.into_iter().collect())
        } else {
            Err(CodecError::InvalidInput)
        }
    }

    fn list(accounts: &BTreeSet<AccountId>) -> Vec<AccountId> {
        accounts.iter().copied().collect()
    }
}

/// The devices of a group as a list, sorted by device.
mod members {
    use super::*;

    #[derive(Debug, TlsDeserialize, TlsSerialize, TlsSize)]
    pub(super) struct Row {
        device: Device,
        joined: u64,
        acknowledged: u64,
    }

    impl Follows for Row {
        fn follows(&self, previous: &Self) -> bool {
            previous.device < self.device
        }
    }

    type Rows = OrderedList<MAX_CONVERSATION_DEVICES>;

    pub(super) fn tls_serialized_len(devices: &BTreeMap<Device, Member>) -> usize {
        Rows::tls_serialized_len(&rows(devices))
    }

    pub(super) fn tls_serialize<W: Write>(
        devices: &BTreeMap<Device, Member>,
        writer: &mut W,
    ) -> Result<usize, CodecError> {
        Rows::tls_serialize(&rows(devices), writer)
    }

    pub(super) fn tls_deserialize<R: Read>(
        reader: &mut R,
    ) -> Result<BTreeMap<Device, Member>, CodecError> {
        let rows: Vec<Row> = Rows::tls_deserialize(reader)?;
        let member = |row: Row| {
            let member = Member {
                joined: row.joined,
                acknowledged: row.acknowledged,
            };
            (row.device, member)
        };
        Ok(rows.into_iter().map(member).collect())
    }

    fn rows(devices: &BTreeMap<Device, Member>) -> Vec<Row> {
        let row = |(device, member): (&Device, &Member)| Row {
            device: *device,
            joined: member.joined,
            acknowledged: member.acknowledged,
        };
        devices.iter().map(row).collect()
    }
}
