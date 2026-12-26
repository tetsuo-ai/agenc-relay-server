//! The relay's service for encrypted conversations in memory, written from its specification
//! (`docs/encrypted-conversations.md`).
//!
//! It is short and slow. The tests of the relay compare the real service with it, and those of
//! clients talk to it. It has no budgets, no limit on what is stored and no storage, and it
//! deletes entries only when a test says so.

mod requests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::check::Checker;
use agenc_relay_conversations::identity::{
    ConversationId, Delivery, Device, DeviceId, Fingerprint, KnownRoster, Principal, Roster,
};
use agenc_relay_conversations::limits::MAX_NOTICE_ENTRY_BYTES;
use agenc_relay_conversations::link::{ApprovedLink, LinkId};
use agenc_relay_conversations::policy::{ConversationPolicy, Kind};
use agenc_relay_conversations::service::{
    Accepted, Answer, Event, Failure, GroupObject, LinkOpen, LogEntry, Notice, WelcomeObject,
};
use agenc_relay_crypto::CryptoError;
use agenc_relay_types::{AccountId, NetworkId};

/// An account as the relay knows it.
#[derive(Clone, Default)]
pub struct Account {
    /// The fingerprint of its root key.
    pub root: Fingerprint,
    /// The highest number that a roster of it ever had.
    pub number: u64,
    /// Its newest roster. A new root key starts without one.
    pub roster: Option<Roster>,
    /// The key packages of its devices.
    pub packages: BTreeMap<DeviceId, Packages>,
    /// Its public label.
    pub label: String,
    /// The nicknames that it uses or reserved. The first one is shown.
    pub nicknames: Vec<String>,
    /// Whether it accepts nobody but itself.
    pub is_shy: bool,
}

/// The key packages of a device, each with the Unix second until which it can be used.
#[derive(Clone, Default)]
pub struct Packages {
    /// Those that are handed out once, the oldest first.
    pub one_time: Vec<(Vec<u8>, u64)>,
    /// The one that is handed out when there is no other.
    pub last_resort: Option<(Vec<u8>, u64)>,
}

/// What the relay keeps for a device in a group.
#[derive(Clone)]
pub struct Membership {
    /// The number of the commit with which it joined, or 0 for the creator.
    pub joined: u64,
    /// The Welcome that came with that commit, with its epoch. It is only [there](Self::waiting)
    /// for a device that has not joined with it.
    pub welcome: Option<(u64, Arc<WelcomeObject>)>,
    /// It has processed the entries up to this number.
    pub acknowledged: u64,
}

impl Membership {
    fn first(&self) -> u64 {
        self.joined.max(1)
    }

    /// The Welcome that waits for the device, with its epoch.
    #[must_use]
    pub fn waiting(&self) -> Option<&(u64, Arc<WelcomeObject>)> {
        let welcome = self.welcome.as_ref();
        welcome.filter(|_| self.acknowledged < self.joined)
    }

    /// It does not need the entries up to this number.
    fn done(&self) -> u64 {
        self.acknowledged.max(self.joined.saturating_sub(1))
    }
}

/// A conversation as the relay knows it.
#[derive(Clone)]
pub struct Conversation {
    /// What it is.
    pub policy: ConversationPolicy,
    /// The current epoch.
    pub epoch: u64,
    /// The group of this epoch. A conversation that cannot go on has none.
    pub group: Option<GroupObject>,
    /// The entries that are still there.
    pub log: Vec<LogEntry>,
    /// The entries up to this number are deleted.
    pub trimmed: u64,
    /// The devices in the group.
    pub members: BTreeMap<Device, Membership>,
    /// The accounts whose devices were in the group, when a restored relay knows only them.
    pub lost: Option<BTreeSet<AccountId>>,
    /// The accounts that have left and not come back.
    pub left: BTreeSet<AccountId>,
    /// The number of the last entry that says of an account that it has left, or 0.
    pub left_at: u64,
    /// The accounts that took part in the conversations that this one has replaced, without those
    /// that have left since then.
    pub before: BTreeSet<AccountId>,
    /// Whether it cannot go on.
    pub is_frozen: bool,
    /// Whether another one has its name or its pair.
    pub is_replaced: bool,
}

impl Conversation {
    /// The number of the last entry.
    #[must_use]
    pub fn head(&self) -> u64 {
        self.trimmed + sequence(self.log.len())
    }

    fn stale(&self) -> Failure {
        Failure::Stale {
            epoch: self.epoch,
            head: self.head(),
        }
    }

    /// The accounts with a device in the group.
    fn present(&self) -> BTreeSet<AccountId> {
        let devices = self.members.keys();
        let accounts = devices.map(|device| device.principal.account).collect();
        self.lost.clone().unwrap_or(accounts)
    }

    /// The accounts that take part: named or present.
    #[must_use]
    pub fn accounts(&self) -> BTreeSet<AccountId> {
        let named = self.policy.principals();
        let named = named.iter().map(|principal| principal.account);
        let all = named.chain(self.present());
        all.filter(|account| !self.left.contains(account)).collect()
    }

    /// Whether it can go on without an account: another admin is there.
    fn can_lose(&self, account: AccountId, accounts: &BTreeMap<AccountId, Account>) -> bool {
        matches!(self.policy.kind, Kind::Channel(_))
            && self.policy.principals().iter().any(|principal| {
                principal.account != account
                    && self.policy.is_admin(principal)
                    && !self.left.contains(&principal.account)
                    && accounts.contains_key(&principal.account)
            })
    }
}

/// What happened to a device in a group, or with it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Moment {
    /// Somebody added it.
    Added,
    /// It joined by itself, or created the group.
    Joined,
    /// It was removed, or its account left.
    Gone,
    /// It sent a message.
    Spoke,
}

/// A device in a conversation at an entry, and what happened.
pub type Memory = (ConversationId, u64, Device, Moment);

/// The relay.
#[derive(Clone)]
pub struct Relay {
    network: NetworkId,
    checker: Arc<Checker>,
    /// The time in Unix milliseconds.
    pub now: u64,
    /// All accounts.
    pub accounts: BTreeMap<AccountId, Account>,
    /// All conversations that are not over.
    pub conversations: BTreeMap<ConversationId, Conversation>,
    /// The links of new devices.
    pub links: BTreeMap<LinkId, (LinkOpen, Option<ApprovedLink>)>,
    /// What the relay wants to tell connected devices.
    pub notices: Vec<(Device, Notice)>,
    /// Everything that ever happened in the groups.
    pub memories: Vec<Memory>,
    /// The most rosters in one answer.
    pub rosters_per_answer: usize,
    /// The most entries in one answer.
    pub entries_per_answer: usize,
}

impl Relay {
    /// A relay without accounts.
    pub fn new(network: NetworkId, now: u64) -> Result<Self, CryptoError> {
        Ok(Self {
            network,
            checker: Arc::new(Checker::new(network)?),
            now,
            accounts: BTreeMap::new(),
            conversations: BTreeMap::new(),
            links: BTreeMap::new(),
            notices: Vec::new(),
            memories: Vec::new(),
            rosters_per_answer: usize::MAX,
            entries_per_answer: usize::MAX,
        })
    }

    // Accounts.

    /// Creates an account.
    pub fn add_account(&mut self, account: AccountId, root: Fingerprint) {
        let new = Account {
            root,
            ..Account::default()
        };
        self.accounts.insert(account, new);
    }

    /// Takes a roster if it is newer than the one that the relay has (section 3.3). A device login
    /// delivers one with 0 for `replaces`.
    pub fn install(&mut self, roster: Roster, replaces: u64) -> Answer<()> {
        let id = roster.principal().account;
        let known = self.accounts.get_mut(&id).ok_or(Failure::NotFound)?;
        let held = KnownRoster {
            root: known.root,
            number: known.number,
            hash: known.roster.as_ref().map(Roster::hash),
        };
        match roster.compare_at_relay(&held, replaces, self.now)? {
            Delivery::Same => return Ok(()),
            Delivery::Newer => known.number = roster.number(),
        }
        let mut dropped = ids(known.roster.as_ref());
        let listed = ids(Some(&roster));
        dropped.retain(|device| !listed.contains(device));
        known.packages.retain(|device, _| listed.contains(device));
        let old = known.roster.replace(roster);
        self.announce(id, &dropped);
        if ids(old.as_ref()).is_empty() && !listed.is_empty() {
            self.announce_where(id, |_| true);
        }
        self.tell(self.devices_of(id));
        Ok(())
    }

    /// Gives an account a new root key. It loses all devices.
    pub fn replace_root(&mut self, account: AccountId, root: Fingerprint) {
        let Some(known) = self.accounts.get_mut(&account) else {
            return;
        };
        if known.root != root {
            known.root = root;
            known.packages.clear();
            let dropped = ids(known.roster.take().as_ref());
            self.announce(account, &dropped);
        }
    }

    /// Deletes an account (section 6.10).
    pub fn delete_account(&mut self, account: AccountId) {
        let Some(known) = self.accounts.remove(&account) else {
            return;
        };
        let mut others = BTreeSet::new();
        let accounts = &self.accounts;
        self.conversations.retain(|_, conversation| {
            let takes_part =
                !conversation.is_replaced && conversation.accounts().contains(&account);
            let stays = !takes_part || conversation.can_lose(account, accounts);
            if !stays {
                others.extend(conversation.accounts());
            }
            stays
        });
        for other in others {
            self.tell(self.devices_of(other));
        }
        self.announce(account, &ids(known.roster.as_ref()));
    }

    /// Whether the account has this device now.
    #[must_use]
    pub fn certifies(&self, device: &Device) -> bool {
        let account = self.accounts.get(&device.principal.account);
        let roster = account.and_then(|account| account.roster.as_ref());
        roster.is_some_and(|roster| roster.certifies(device))
    }

    /// The devices of an account.
    #[must_use]
    pub fn devices_of(&self, account: AccountId) -> Vec<Device> {
        let account = self.accounts.get(&account);
        let roster = account.and_then(|account| account.roster.as_ref());
        let devices = roster.into_iter().flat_map(|roster| {
            let principal = roster.principal();
            let devices = roster.devices().iter();
            devices.map(move |device| Device {
                principal,
                leaf_hash: device.leaf_hash,
            })
        });
        devices.collect()
    }

    /// Writes into the logs that an account has lost devices that are in the group.
    fn announce(&mut self, account: AccountId, dropped: &BTreeSet<DeviceId>) {
        self.announce_where(account, |conversation| {
            let mut devices = conversation.members.keys();
            devices.any(|one| one.principal.account == account && dropped.contains(&one.id()))
        });
    }

    /// Writes into the logs of these conversations that the devices of an account have changed.
    fn announce_where(&mut self, account: AccountId, concerns: impl Fn(&Conversation) -> bool) {
        let concerned = self.conversations.iter().filter(|(_, conversation)| {
            !conversation.is_frozen
                && !conversation.is_replaced
                && conversation.accounts().contains(&account)
                && concerns(conversation)
        });
        let concerned: Vec<_> = concerned.map(|(id, _)| *id).collect();
        for id in concerned {
            let readers = self.readers(id);
            self.append(id, Event::Directory(account), &readers);
        }
    }

    fn accepts(&self, account: AccountId, caller: AccountId) -> bool {
        let known = self.accounts.get(&account);
        known.is_some_and(|known| account == caller || !known.is_shy)
    }

    fn is_current(&self, principal: &Principal) -> bool {
        let known = self.accounts.get(&principal.account);
        known.is_some_and(|known| known.root == principal.root)
    }

    /// Whether the caller may see the roster of an account.
    fn may_see(&self, account: AccountId, caller: &Principal) -> bool {
        let is_shared = |conversation: &Conversation| {
            conversation.policy.admits(caller) && conversation.accounts().contains(&account)
        };
        account == caller.account
            || self.accepts(account, caller.account)
            || self.conversations.values().any(is_shared)
    }

    fn visible_roster(&self, account: AccountId, caller: &Principal) -> Option<&Roster> {
        let known = self.accounts.get(&account);
        let known = known.filter(|_| self.may_see(account, caller));
        known.and_then(|known| known.roster.as_ref())
    }

    // Conversations.

    /// A conversation, if somebody may know about it.
    fn known_to(&self, id: ConversationId, caller: &Principal) -> Answer<&Conversation> {
        let conversation = self.conversations.get(&id);
        let conversation = conversation.filter(|conversation| {
            let policy = &conversation.policy;
            policy.admits(caller) || policy.named(caller.account).is_some()
        });
        conversation.ok_or(Failure::NotFound)
    }

    /// Whether the relay delivers a conversation to a device.
    #[must_use]
    pub fn reads(&self, conversation: &Conversation, device: &Device) -> bool {
        conversation.members.contains_key(device)
            && !conversation.left.contains(&device.principal.account)
            && self.certifies(device)
    }

    /// The devices to which the relay delivers a conversation.
    #[must_use]
    pub fn readers(&self, id: ConversationId) -> Vec<Device> {
        let conversation = self.conversations.get(&id);
        let devices = conversation.into_iter().flat_map(|conversation| {
            let devices = conversation.members.keys();
            devices.filter(|device| self.reads(conversation, device))
        });
        devices.copied().collect()
    }

    /// Adds an entry to a log and tells these devices.
    pub fn append(&mut self, id: ConversationId, event: Event, readers: &[Device]) -> Accepted {
        let accepted_at = self.now;
        let Some(conversation) = self.conversations.get_mut(&id) else {
            panic!("an entry without a conversation");
        };
        let entry = LogEntry {
            sequence: conversation.head() + 1,
            accepted_at,
            event,
        };
        conversation.log.push(entry.clone());
        let accepted = Accepted {
            sequence: entry.sequence,
            accepted_at,
        };
        let length = entry.encode().map_or(usize::MAX, |entry| entry.len());
        let notice = if length > MAX_NOTICE_ENTRY_BYTES {
            Notice::Advanced {
                conversation: id,
                head: entry.sequence,
            }
        } else {
            Notice::Entry {
                conversation: id,
                entry,
            }
        };
        let notices = readers.iter().map(|device| (*device, notice.clone()));
        self.notices.extend(notices);
        accepted
    }

    /// Says to these devices that something has changed.
    fn tell(&mut self, devices: impl IntoIterator<Item = Device>) {
        let notices = devices.into_iter().map(|device| (device, Notice::Changed));
        self.notices.extend(notices);
    }

    fn tell_accounts(&mut self, accounts: &BTreeSet<AccountId>, except: &Device) {
        for account in accounts {
            let devices = self.devices_of(*account).into_iter();
            self.tell(devices.filter(|device| device != except));
        }
    }

    /// Deletes what nobody needs any more: entries that every device has, and conversations that
    /// were only there to be read.
    pub fn tidy(&mut self) {
        let ids: Vec<_> = self.conversations.keys().copied().collect();
        for id in ids {
            let readers = self.readers(id);
            let Some(conversation) = self.conversations.get_mut(&id) else {
                continue;
            };
            for (device, member) in &mut conversation.members {
                if !readers.contains(device) || member.waiting().is_none() {
                    member.welcome = None;
                }
            }
            let members = readers
                .iter()
                .filter_map(|one| conversation.members.get(one));
            let read_by_all = members.map(Membership::done).min();
            let first = read_by_all.unwrap_or(conversation.head()) + 1;
            self.trim(id, first);
        }
    }

    /// Deletes the entries of a conversation before this number, and the Welcomes that came with
    /// them.
    pub fn trim(&mut self, id: ConversationId, first: u64) {
        let Some(conversation) = self.conversations.get_mut(&id) else {
            return;
        };
        while conversation.trimmed + 1 < first && !conversation.log.is_empty() {
            conversation.log.remove(0);
            conversation.trimmed += 1;
        }
        for member in conversation.members.values_mut() {
            if member.joined <= conversation.trimmed {
                member.welcome = None;
            }
        }
        if conversation.is_replaced && conversation.log.is_empty() {
            self.conversations.remove(&id);
        }
    }

    /// Becomes what this relay is after it was restored from a backup that was made right now.
    pub fn lose_logs(&mut self) {
        self.conversations.retain(|_, one| !one.is_replaced);
        for conversation in self.conversations.values_mut() {
            conversation.lost = Some(conversation.present());
            conversation.members.clear();
            conversation.is_frozen = true;
            conversation.group = None;
            conversation.trimmed = conversation.head();
            conversation.log.clear();
        }
        for account in self.accounts.values_mut() {
            for packages in account.packages.values_mut() {
                packages.one_time.clear();
            }
        }
        self.links.clear();
        self.notices.clear();
    }
}

fn ids(roster: Option<&Roster>) -> BTreeSet<DeviceId> {
    let devices = roster.into_iter().flat_map(|roster| roster.devices());
    devices.map(|device| device.id()).collect()
}

fn sequence(number: usize) -> u64 {
    u64::try_from(number).expect("a small number")
}
