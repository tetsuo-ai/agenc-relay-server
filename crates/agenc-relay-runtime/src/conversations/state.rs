//! What the relay knows of its conversations and key packages.
//!
//! All of it is read at the start and stays in memory. The large parts do not: entries, groups,
//! Welcomes and key packages. It changes only by an [`Update`], once the rows of the update are
//! stored.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

use agenc_relay_config::{Config, uncounted_memory};
use agenc_relay_conversations::identity::{ConversationId, Device, DeviceId, Principal};
use agenc_relay_conversations::limits::{MAX_ACCOUNT_CONVERSATIONS, MAX_KEY_PACKAGE_BYTES};
use agenc_relay_conversations::policy::{
    Channel, ConversationPolicy, Kind, Participant, Visibility,
};
use agenc_relay_conversations::service::{Failure, Notice};
use agenc_relay_conversations::stored::{
    CONVERSATION_BYTES, Member, Phase, StoredConversation, StoredLog, StoredMembers,
    StoredPackages, row_bytes,
};
use agenc_relay_domain::DomainState;
use agenc_relay_types::{AccountId, UserId};

use super::rows::DeviceKey;
use super::update::{Audience, Closing, Draft, Update};
use crate::RuntimeError;
use crate::sync::Arc;

const DAY_MILLIS: u64 = 24 * 60 * 60 * 1_000;
/// Memory that a conversation takes besides its people and their devices.
const CONVERSATION_MEMORY: usize = 3_584;

/// How much the relay keeps. The operator sets it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KeepLimits {
    /// How long an entry stays in a log that somebody has not read, in milliseconds.
    pub(crate) retention: u64,
    /// Most bytes of one conversation.
    pub(crate) conversation: u64,
    /// Most bytes of all conversations and key packages together.
    pub(crate) total: u64,
    /// Most bytes of memory for what is known of all conversations.
    pub(crate) memory: u64,
}

impl From<&Config> for KeepLimits {
    fn from(config: &Config) -> Self {
        let conversations = &config.conversations;
        Self {
            retention: conversations.retention_days * DAY_MILLIS,
            conversation: conversations.conversation_max_bytes,
            total: conversations.total_max_bytes,
            memory: uncounted_memory(config.server.memory_budget_bytes) / 2,
        }
    }
}

/// A conversation.
#[derive(Clone)]
pub(crate) struct Conversation {
    /// What it is and who takes part.
    pub(crate) record: StoredConversation,
    /// Its group and its log. They are not part of a backup, so a restored relay has lost them.
    pub(crate) group: Option<Group>,
}

/// The devices of a conversation and what they say.
#[derive(Clone)]
pub(crate) struct Group {
    /// Tells it from other groups that the relay had since its start. When a conversation is over,
    /// its creator can create another one with the same ID.
    pub(super) number: u64,
    pub(crate) members: StoredMembers,
    /// Whether devices have read on since the members were stored.
    pub(super) has_moved: bool,
    pub(crate) log: StoredLog,
}

impl Group {
    /// These rows, as they are stored.
    pub(super) const fn new(number: u64, members: StoredMembers, log: StoredLog) -> Self {
        Self {
            number,
            members,
            has_moved: false,
            log,
        }
    }
}

impl Conversation {
    /// Whether it goes on. If not, it has to be replaced.
    pub(crate) fn is_open(&self) -> bool {
        self.record.phase == Phase::Open && self.log().is_some_and(|log| log.group().is_some())
    }

    /// The log, if the conversation goes on.
    pub(crate) fn open_log(&self) -> Option<&StoredLog> {
        self.log().filter(|_| self.is_open())
    }

    /// Whether it has to be replaced, because the relay has lost its group.
    pub(crate) fn is_frozen(&self) -> bool {
        !self.is_open() && !self.is_replaced()
    }

    /// Whether it has the name or the pair that its policy says. A replaced one has lost it.
    pub(crate) fn is_replaced(&self) -> bool {
        self.record.phase == Phase::Replaced
    }

    pub(crate) fn policy(&self) -> &ConversationPolicy {
        &self.record.policy
    }

    /// The policy of a channel.
    pub(crate) fn channel(&self) -> Option<&Channel> {
        match &self.record.policy.kind {
            Kind::Channel(channel) => Some(channel),
            Kind::Direct(_) => None,
        }
    }

    pub(crate) fn log(&self) -> Option<&StoredLog> {
        self.group.as_ref().map(|group| &group.log)
    }

    /// The devices in the group, sorted.
    pub(crate) fn members(&self) -> impl Iterator<Item = (&Device, &Member)> {
        let members = self.group.as_ref().map(|group| &group.members.devices);
        members.into_iter().flatten()
    }

    pub(crate) fn member(&self, device: &Device) -> Option<&Member> {
        self.group.as_ref()?.members.devices.get(device)
    }

    /// The devices of an account in the group, also those with an earlier root key.
    pub(crate) fn members_of(&self, account: AccountId) -> impl Iterator<Item = &Device> {
        let [first, last] = [[0; 32], [u8::MAX; 32]].map(|bytes| Device {
            principal: Principal {
                account,
                root: bytes,
            },
            leaf_hash: bytes,
        });
        let members = self.group.as_ref().map(|group| &group.members.devices);
        let members = members.map(|devices| devices.range(first..=last));
        members.into_iter().flatten().map(|(device, _)| device)
    }

    /// Whether the relay delivers the conversation to a device: it is in the group, its account has
    /// not left, and the account still has the device.
    pub(crate) fn reads(&self, domain: &DomainState, device: &Device) -> bool {
        self.member(device).is_some()
            && !self.record.left.contains(&device.principal.account)
            && certifies(domain, device)
    }

    /// The devices to which the relay delivers.
    pub(crate) fn readers(&self, domain: &DomainState) -> impl Iterator<Item = (&Device, &Member)> {
        self.members()
            .filter(|(device, _)| self.reads(domain, device))
    }

    /// The answer to a request that was made for another epoch.
    pub(crate) fn stale(&self) -> Failure {
        let (epoch, head) = self.log().map_or((0, 0), |log| (log.epoch(), log.head()));
        Failure::Stale { epoch, head }
    }

    /// Bytes that count towards the limits.
    pub(crate) fn bytes(&self) -> u64 {
        self.log().map_or(CONVERSATION_BYTES, StoredLog::bytes)
    }

    /// About how much memory it takes.
    pub(super) fn memory(&self) -> u64 {
        let group = self.group.as_ref();
        memory_of(
            &self.record,
            group.map_or(0, |group| group.members.devices.len()),
        )
    }
}

/// About how much memory a conversation with so many devices takes.
pub(super) fn memory_of(record: &StoredConversation, devices: usize) -> u64 {
    const PARTICIPANT: usize = 2 * size_of::<Participant>();
    const ACCOUNT: usize = in_map(size_of::<AccountId>());
    const DEVICE: usize = in_map(size_of::<(Device, Member)>());
    // The conversation in the list of an account.
    const LISTED: usize = in_map(size_of::<ConversationId>());
    let (named, banned) = match &record.policy.kind {
        Kind::Direct(_) => (2, 0),
        Kind::Channel(channel) => (channel.participants.len(), channel.banned.len()),
    };
    let present = record.present.len();
    let bytes = CONVERSATION_MEMORY
        + named * PARTICIPANT
        + (present + banned + record.left.len() + record.before.len()) * ACCOUNT
        + named.max(present) * LISTED
        + devices * DEVICE;
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// What an entry of this size takes in a large map. A node has room for eleven, and there are at
/// least five.
const fn in_map(size: usize) -> usize {
    size * 11 / 5
}

/// Whether the account has this device now: with this root key and this leaf key.
pub(crate) fn certifies(domain: &DomainState, device: &Device) -> bool {
    let account = domain.account(device.principal.account);
    account.is_some_and(|account| {
        let known = account.devices().get(device.id());
        *account.root() == device.principal.root
            && known.is_some_and(|known| known.leaf_hash == device.leaf_hash)
    })
}

/// The key packages of a device.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct DevicePackages {
    /// The Unix second until which the last-resort package can be used.
    pub(crate) last_resort: Option<u64>,
    /// The one-time packages.
    pub(crate) one_time: StoredPackages,
}

impl DevicePackages {
    /// Bytes that count towards the limits. Every package counts as if it was one of the largest.
    pub(crate) fn bytes(&self) -> u64 {
        let packages = self.one_time.packages.len() + usize::from(self.last_resort.is_some());
        let packages = u64::try_from(packages).unwrap_or(u64::MAX);
        packages.saturating_mul(row_bytes(MAX_KEY_PACKAGE_BYTES))
    }
}

/// The conversations and key packages of the relay. An edge has none.
pub(crate) struct Conversations {
    pub(super) limits: KeepLimits,
    all: BTreeMap<ConversationId, Conversation>,
    /// Those that are over but still have rows, and whether only the last one is left.
    closing: BTreeMap<ConversationId, bool>,
    /// The channels by name, without those that are replaced.
    names: BTreeMap<String, ConversationId>,
    /// Those of them that everybody may find.
    listed: BTreeMap<String, ConversationId>,
    /// The direct conversations by their two accounts, without those that are replaced.
    pairs: BTreeMap<(AccountId, AccountId), ConversationId>,
    /// Where an account is named or has a device in the group, also if it has left.
    of_account: BTreeMap<AccountId, BTreeSet<ConversationId>>,
    by_size: BTreeSet<(u64, ConversationId)>,
    packages: BTreeMap<DeviceKey, DevicePackages>,
    /// Bytes of all conversations and key packages.
    bytes: u64,
    /// About how much memory all conversations take.
    memory: u64,
    /// How many conversations are frozen.
    frozen: usize,
    /// The number of the newest group.
    groups: u64,
    /// Conversations that the next sweep has to look at.
    pub(super) changed: BTreeSet<ConversationId>,
    /// Conversations that are too large or have rows to delete.
    pub(super) urgent: BTreeSet<ConversationId>,
    /// Rows that could not be read at the start.
    pub(super) damaged_rows: u64,
    notices: Vec<(Audience, Arc<[u8]>)>,
}

impl Conversations {
    pub(crate) const fn new(limits: KeepLimits) -> Self {
        Self {
            limits,
            all: BTreeMap::new(),
            closing: BTreeMap::new(),
            names: BTreeMap::new(),
            listed: BTreeMap::new(),
            pairs: BTreeMap::new(),
            of_account: BTreeMap::new(),
            by_size: BTreeSet::new(),
            packages: BTreeMap::new(),
            bytes: 0,
            memory: 0,
            frozen: 0,
            groups: 0,
            changed: BTreeSet::new(),
            urgent: BTreeSet::new(),
            damaged_rows: 0,
            notices: Vec::new(),
        }
    }

    /// Applies a changed configuration. What is too large now is shortened soon.
    pub(crate) fn set_limits(&mut self, limits: KeepLimits) {
        self.limits = limits;
        let sizes = self.by_size.iter().rev();
        let too_large = sizes.take_while(|(bytes, _)| *bytes > limits.conversation);
        self.urgent.extend(too_large.map(|(_, id)| *id));
    }

    pub(crate) fn get(&self, id: ConversationId) -> Option<&Conversation> {
        self.all.get(&id)
    }

    /// All conversations, sorted by ID.
    #[cfg(test)]
    pub(crate) fn iter(&self) -> impl Iterator<Item = (ConversationId, &Conversation)> {
        self.all
            .iter()
            .map(|(id, conversation)| (*id, conversation))
    }

    /// The conversations after this one, or all.
    pub(super) fn after(&self, id: Option<ConversationId>) -> impl Iterator<Item = ConversationId> {
        let rest = self.all.range((id.map_or(Unbounded, Excluded), Unbounded));
        rest.map(|(id, _)| *id)
    }

    /// The channel with this name.
    pub(crate) fn channel(&self, name: &str) -> Option<(ConversationId, &Conversation)> {
        self.with(*self.names.get(name)?)
    }

    /// The channels that everybody may find with a name after this one, sorted by name.
    pub(crate) fn listed_after(
        &self,
        name: &str,
    ) -> impl Iterator<Item = (ConversationId, &Conversation)> {
        let rest = self.listed.range::<str, _>((Excluded(name), Unbounded));
        rest.filter_map(|(_, id)| self.with(*id))
    }

    /// The conversation that has the pair or the name of this policy.
    pub(crate) fn holder(
        &self,
        policy: &ConversationPolicy,
    ) -> Option<(ConversationId, &Conversation)> {
        match &policy.kind {
            Kind::Direct(direct) => {
                let pair = (direct.low.account, direct.high.account);
                self.with(*self.pairs.get(&pair)?)
            }
            Kind::Channel(channel) => self.channel(&channel.name),
        }
    }

    /// The conversations in which an account is named or has a device, sorted by ID. It may have
    /// left them.
    pub(crate) fn of_account(
        &self,
        account: AccountId,
    ) -> impl Iterator<Item = (ConversationId, &Conversation)> {
        let ids = self.of_account.get(&account).into_iter().flatten();
        ids.filter_map(|id| self.with(*id))
    }

    /// In how many conversations an account takes part.
    pub(crate) fn count_of(&self, account: AccountId) -> usize {
        let counted = self.of_account(account).filter(|(_, conversation)| {
            !conversation.is_replaced() && conversation.record.has(account)
        });
        counted.count()
    }

    /// Whether an account may take part in another conversation.
    pub(crate) fn has_room_for(&self, account: AccountId) -> bool {
        let ids = self.of_account.get(&account);
        ids.is_none_or(|ids| ids.len() < MAX_ACCOUNT_CONVERSATIONS)
            || self.count_of(account) < MAX_ACCOUNT_CONVERSATIONS
    }

    /// Whether there is room for so many more bytes.
    pub(crate) const fn has_room(&self, bytes: u64) -> bool {
        self.bytes.saturating_add(bytes) <= self.limits.total
    }

    /// Whether the conversations may take so much more memory. Those that take no more than before
    /// always may.
    pub(super) const fn has_memory(&self, more: u64) -> bool {
        more == 0 || self.memory.saturating_add(more) <= self.limits.memory
    }

    /// Bytes of all conversations and key packages.
    pub(crate) const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// About how much memory all conversations take.
    pub(super) const fn memory(&self) -> u64 {
        self.memory
    }

    /// How many direct conversations and encrypted channels there are, how many of these are
    /// frozen, how many others were replaced but still have entries, and how many devices have key
    /// packages.
    pub(super) fn counts(&self) -> [usize; 5] {
        let (direct, channels) = (self.pairs.len(), self.names.len());
        let replaced = self.all.len().saturating_sub(direct + channels);
        [direct, channels, self.frozen, replaced, self.packages.len()]
    }

    /// Whether everything together has more bytes than it may have.
    pub(super) const fn is_too_large(&self) -> bool {
        self.bytes > self.limits.total
    }

    /// The bytes that have to go when everything together is too large. That is a little more than
    /// necessary, so that it is not too large again at once.
    pub(super) const fn excess(&self) -> u64 {
        self.bytes.saturating_sub(self.limits.total / 20 * 19)
    }

    /// The largest conversations first.
    pub(super) fn by_size(&self) -> impl Iterator<Item = (u64, ConversationId, &Conversation)> {
        let ids = self.by_size.iter().rev();
        ids.filter_map(|(bytes, id)| Some((*bytes, *id, self.all.get(id)?)))
    }

    /// Whether a conversation with this ID is over but still has rows.
    pub(super) fn is_closing(&self, id: ConversationId) -> bool {
        self.closing.contains_key(&id)
    }

    /// A conversation that is over but still has rows, and whether only the last one is left. It is
    /// none of `except`.
    pub(super) fn closing(
        &self,
        except: &BTreeSet<ConversationId>,
    ) -> Option<(ConversationId, bool)> {
        let mut closing = self.closing.iter();
        let (id, is_empty) = closing.find(|(id, _)| !except.contains(id))?;
        Some((*id, *is_empty))
    }

    /// The key packages of a device.
    pub(crate) fn packages(&self, device: DeviceKey) -> Option<&DevicePackages> {
        self.packages.get(&device)
    }

    /// The key packages of the devices after this one, or of all.
    pub(super) fn packages_after(
        &self,
        device: Option<DeviceKey>,
    ) -> impl Iterator<Item = (DeviceKey, &DevicePackages)> {
        let rest = (device.map_or(Unbounded, Excluded), Unbounded);
        let packages = self.packages.range(rest);
        packages.map(|(device, packages)| (*device, packages))
    }

    /// The devices of an account that have key packages.
    pub(crate) fn packages_of(
        &self,
        account: AccountId,
    ) -> impl Iterator<Item = (DeviceKey, &DevicePackages)> {
        let first = (account, DeviceId::from_bytes([0; 16]));
        let last = (account, DeviceId::from_bytes([u8::MAX; 16]));
        let packages = self.packages.range(first..=last);
        packages.map(|(device, packages)| (*device, packages))
    }

    /// Notes how far a device has read. That is stored with the next change of the members.
    pub(crate) fn acknowledge(&mut self, id: ConversationId, device: &Device, sequence: u64) {
        let Some(group) = self.all.get_mut(&id).and_then(|one| one.group.as_mut()) else {
            return;
        };
        let head = group.log.head();
        if let Some(member) = group.members.devices.get_mut(device)
            && sequence.min(head) > member.acknowledged
        {
            member.acknowledged = sequence.min(head);
            group.has_moved = true;
            self.changed.insert(id);
        }
    }

    /// Ends a conversation because an operator wants that. The row that says so is stored.
    pub(crate) fn close(&mut self, id: ConversationId) -> Result<(), RuntimeError> {
        let mut update = Update::default();
        if let Some(conversation) = self.get(id) {
            let accounts = Audience::accounts(conversation.record.accounts());
            update.tell(accounts, &Notice::Changed)?;
        }
        update.close(id);
        self.apply(update, &[]);
        Ok(())
    }

    /// Goes by a change whose rows are stored. `deleted` says how many rows each range that was to
    /// be deleted had.
    pub(crate) fn apply(&mut self, update: Update, deleted: &[u16]) {
        let Update {
            drafts,
            packages,
            closing,
            notices,
            ..
        } = update;
        for (id, draft) in drafts {
            self.change(id, draft);
        }
        for (device, packages) in packages {
            self.put_packages(device, packages);
        }
        match closing {
            Some(Closing::Rows { id, limit }) if deleted.iter().all(|rows| *rows < limit) => {
                self.closing.insert(id, true);
            }
            Some(Closing::Record(id)) => {
                self.closing.remove(&id);
            }
            _ => {}
        }
        self.notices.extend(notices);
    }

    /// The number of a new group.
    pub(super) const fn next_group(&mut self) -> u64 {
        self.groups += 1;
        self.groups
    }

    /// Takes over a conversation that was read at the start. `None`: it is over. So is a replaced
    /// one without entries.
    pub(super) fn restore(&mut self, id: ConversationId, conversation: Option<Conversation>) {
        let is_there =
            |one: &Conversation| !one.is_replaced() || one.log().is_some_and(|log| !log.is_empty());
        let Some(conversation) = conversation.filter(is_there) else {
            self.closing.insert(id, false);
            return;
        };
        self.link(id, &conversation.record);
        self.put(id, conversation);
    }

    /// Replaces or deletes the packages of a device.
    pub(super) fn put_packages(&mut self, device: DeviceKey, packages: DevicePackages) {
        self.bytes = self.bytes.saturating_add(packages.bytes());
        let old = if packages == DevicePackages::default() {
            self.packages.remove(&device)
        } else {
            self.packages.insert(device, packages)
        };
        let old = old.map_or(0, |old| old.bytes());
        self.bytes = self.bytes.saturating_sub(old);
    }

    /// Tells devices something at once.
    pub(super) fn tell(&mut self, audience: Audience, notice: Arc<[u8]>) {
        self.notices.push((audience, notice));
    }

    /// The notices since the last call, each with the sessions that get it.
    pub(crate) fn take_notices(&mut self, domain: &DomainState) -> Vec<(Vec<UserId>, Arc<[u8]>)> {
        let notices = std::mem::take(&mut self.notices);
        let addressed = notices
            .into_iter()
            .map(|(audience, notice)| (audience.sessions(self, domain), notice));
        addressed
            .filter(|(sessions, _)| !sessions.is_empty())
            .collect()
    }

    /// Puts the changed parts of a conversation in their places.
    fn change(&mut self, id: ConversationId, draft: Draft) {
        let old = self.take(id);
        if let Some(old) = &old
            && (draft.is_over || draft.record.is_some())
        {
            self.unlink(id, &old.record);
        }
        if draft.is_over {
            self.closing.insert(id, false);
            return;
        }
        if let Some(record) = &draft.record {
            self.link(id, record);
        }
        let number = self.next_group();
        if let Some(conversation) = draft.onto(old, number) {
            self.changed.insert(id);
            self.put(id, conversation);
        }
    }

    fn put(&mut self, id: ConversationId, conversation: Conversation) {
        let bytes = conversation.bytes();
        let is_urgent = |log: &StoredLog| {
            log.has_old_rows() || bytes > self.limits.conversation && !log.is_empty()
        };
        if conversation.log().is_some_and(is_urgent) {
            self.urgent.insert(id);
        }
        self.by_size.insert((bytes, id));
        self.bytes = self.bytes.saturating_add(bytes);
        self.memory = self.memory.saturating_add(conversation.memory());
        self.frozen += usize::from(conversation.is_frozen());
        self.all.insert(id, conversation);
    }

    /// The opposite of [`put`](Self::put).
    fn take(&mut self, id: ConversationId) -> Option<Conversation> {
        let conversation = self.all.remove(&id)?;
        let bytes = conversation.bytes();
        self.by_size.remove(&(bytes, id));
        self.bytes = self.bytes.saturating_sub(bytes);
        self.memory = self.memory.saturating_sub(conversation.memory());
        self.frozen -= usize::from(conversation.is_frozen());
        Some(conversation)
    }

    /// Panics if the lookups do not say what the conversations and the packages say.
    #[cfg(test)]
    pub(super) fn check_lookups(&self) {
        let mut rebuilt = Self::new(self.limits);
        for (id, conversation) in &self.all {
            rebuilt.restore(*id, Some(conversation.clone()));
        }
        for (device, packages) in &self.packages {
            rebuilt.put_packages(*device, packages.clone());
        }
        assert!(self.all.keys().eq(rebuilt.all.keys()));
        assert_eq!(self.names, rebuilt.names);
        assert_eq!(self.listed, rebuilt.listed);
        assert_eq!(self.pairs, rebuilt.pairs);
        assert_eq!(self.of_account, rebuilt.of_account);
        assert_eq!(self.by_size, rebuilt.by_size);
        assert_eq!(self.packages, rebuilt.packages);
        assert_eq!(self.bytes, rebuilt.bytes);
        assert_eq!(self.memory, rebuilt.memory);
        assert_eq!(self.frozen, rebuilt.frozen);
    }

    fn with(&self, id: ConversationId) -> Option<(ConversationId, &Conversation)> {
        Some((id, self.all.get(&id)?))
    }

    /// Enters a conversation in the lookups.
    fn link(&mut self, id: ConversationId, record: &StoredConversation) {
        for account in involved(record) {
            self.of_account.entry(account).or_default().insert(id);
        }
        if record.phase == Phase::Replaced {
            return;
        }
        match &record.policy.kind {
            Kind::Direct(direct) => {
                let pair = (direct.low.account, direct.high.account);
                self.pairs.insert(pair, id);
            }
            Kind::Channel(channel) => {
                self.names.insert(channel.name.clone(), id);
                if channel.visibility == Visibility::Listed {
                    self.listed.insert(channel.name.clone(), id);
                }
            }
        }
    }

    /// Takes a conversation out of the lookups.
    fn unlink(&mut self, id: ConversationId, record: &StoredConversation) {
        for account in involved(record) {
            if let Some(ids) = self.of_account.get_mut(&account) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.of_account.remove(&account);
                }
            }
        }
        // The next conversation with this name or pair may be there already.
        match &record.policy.kind {
            Kind::Direct(direct) => {
                let pair = (direct.low.account, direct.high.account);
                if self.pairs.get(&pair) == Some(&id) {
                    self.pairs.remove(&pair);
                }
            }
            Kind::Channel(channel) => {
                for names in [&mut self.names, &mut self.listed] {
                    if names.get(&channel.name) == Some(&id) {
                        names.remove(&channel.name);
                    }
                }
            }
        }
    }
}

/// The accounts that a conversation names or that have a device in its group.
fn involved(record: &StoredConversation) -> BTreeSet<AccountId> {
    let named = record.policy.principals();
    let named = named.iter().map(|principal| principal.account);
    named.chain(record.present.iter().copied()).collect()
}
