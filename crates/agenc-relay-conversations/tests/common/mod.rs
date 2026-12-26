//! A relay and devices in memory, and the tools of a member that cheats.
#![allow(
    dead_code,
    missing_docs,
    unreachable_pub,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

pub mod kit;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::rc::Rc;
use std::thread;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::check::{Checker, NewEpoch, Refusal, message_epoch};
use agenc_relay_conversations::client::{Applied, CheckedPackage, Client, Edit, Error, Message};
use agenc_relay_conversations::identity::{
    ConversationId, Credential, Device, Principal, Roster, RosterDevice, next_number,
};
use agenc_relay_conversations::message::{Comparison, Content, ContentKind, History, message_hash};
use agenc_relay_conversations::policy::{
    Channel, ConversationPolicy, JoinRule, Kind, Participant, PostingRule, Role, Visibility,
};
use agenc_relay_conversations::rules::{Change, SUITE, devices_of};
use agenc_relay_conversations::service::{
    Accepted, Answer, Claimed, Commit, ConversationState, Create, Download, DownloadPart, Event,
    Failure, Fetch, Fetched, GroupObject, Item, LogEntry, Operation, Package, Request, Send,
    Standing, SyncResult, WelcomeObject, fit,
};
use agenc_relay_crypto::SigningKey;
use agenc_relay_types::{AccountId, AccountRandomId, NetworkId};
use openmls::prelude::group_info::VerifiableGroupInfo;
use openmls::prelude::{
    ConfirmationTag, Extension, Extensions, ExternalPubExtension, GroupContext, KeyPackage,
    LeafNodeIndex, LeafNodeLifetimePolicy, MlsGroup, MlsMessageBodyIn, MlsMessageIn,
    ProcessedMessageContent, ProposalStore, ProtocolVersion, PublicGroup, RatchetTreeIn,
    SignContent, UnknownExtension, Verifiable as _,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::MemoryStorage;
use openmls_traits::signatures::Signer as _;
use tls_codec::{Deserialize as _, Serialize as _};

use kit::{Backend, Crypto, Kit};

/// Random numbers that are the same in every run: SplitMix64.
pub struct Dice(pub u64);

impl Dice {
    /// A number below `sides`.
    pub fn roll(&mut self, sides: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % sides as u64) as usize
    }
}

/// Does the jobs at the same time and returns the results in the order of the jobs.
pub fn in_parallel<J: Debug + std::marker::Send, T: std::marker::Send>(
    jobs: impl IntoIterator<Item = J>,
    work: impl Fn(J) -> T + Sync,
) -> Vec<T> {
    let work = &work;
    thread::scope(|scope| {
        let threads: Vec<_> = jobs
            .into_iter()
            .map(|job| (format!("{job:?}"), scope.spawn(move || work(job))))
            .collect();
        threads
            .into_iter()
            .map(|(job, thread)| {
                thread
                    .join()
                    .unwrap_or_else(|_| panic!("job {job} has failed"))
            })
            .collect()
    })
}

/// `opaque value<V>` as RFC 9420 writes it.
pub fn vector(content: &[u8]) -> Vec<u8> {
    let length = content.len();
    let length = match length {
        0..0x40 => vec![length as u8],
        0x40..0x4000 => (0x4000 | length as u16).to_be_bytes().to_vec(),
        _ => (0x8000_0000 | length as u32).to_be_bytes().to_vec(),
    };
    [&length, content].concat()
}

/// A fixed time in Unix milliseconds, far from the real one, so that nothing depends on the clock
/// of the machine.
pub const NOW: u64 = 1_900_000_000_000;
pub const DAY: u64 = 24 * 3_600 * 1_000;
pub const NETWORK: NetworkId = NetworkId::from_bytes([7; 32]);
pub const CONVERSATION: ConversationId = ConversationId::from_bytes([1; 32]);

/// The account with this number. Accounts are ordered like their numbers.
pub fn account(number: u16) -> AccountId {
    let [high, low] = number.to_be_bytes();
    let mut bytes = [low; 16];
    bytes[0] = high;
    AccountRandomId::from_bytes(bytes).to_account_id()
}

/// The private root key of a person: the first one of the account, or a later one.
pub fn root_key(number: u16, generation: u8) -> SigningKey {
    let [high, low] = number.to_be_bytes();
    let mut seed = [low; 64];
    (seed[0], seed[1]) = (high, generation);
    SigningKey::from_seed(&seed)
}

pub fn person(number: u16) -> Principal {
    Principal {
        account: account(number),
        root: root_key(number, 0).public_key().fingerprint(),
    }
}

/// The same account after its root key was replaced.
pub fn renewed(number: u16) -> Principal {
    Principal {
        account: account(number),
        root: root_key(number, 1).public_key().fingerprint(),
    }
}

/// The private root key that speaks for a person.
fn root_of(principal: &Principal) -> SigningKey {
    let random = principal.account.random().as_bytes().to_owned();
    let number = u16::from_be_bytes([random[0], random[1]]);
    (0..=1)
        .map(|generation| root_key(number, generation))
        .find(|root| root.public_key().fingerprint() == principal.root)
        .expect("an unknown root key")
}

/// The credential of a person's device with this leaf key.
pub fn sign_credential(principal: &Principal, leaf_key: &[u8]) -> Credential {
    Credential::sign(&root_of(principal), NETWORK, principal.account, leaf_key).unwrap()
}

/// A channel with these participants. The first one is an admin.
pub fn channel(people: &[Principal], join: JoinRule) -> Channel {
    let mut participants: Vec<_> = people
        .iter()
        .enumerate()
        .map(|(position, principal)| Participant {
            principal: *principal,
            role: if position == 0 {
                Role::Admin
            } else {
                Role::Member
            },
        })
        .collect();
    participants.sort_by_key(|participant| participant.principal);
    Channel {
        name: "#lab".into(),
        topic: "tests".into(),
        join,
        posting: PostingRule::Members,
        visibility: Visibility::Unlisted,
        participants,
        banned: Vec::new(),
    }
}

pub fn policy(channel: Channel) -> ConversationPolicy {
    ConversationPolicy::channel(NETWORK, channel)
}

pub fn direct(one: u16, other: u16) -> ConversationPolicy {
    ConversationPolicy::direct(NETWORK, person(one), person(other))
}

/// The newest roster of every account, shared by the relay and the devices of a test.
#[derive(Clone, Default)]
pub struct Rosters(Rc<RefCell<BTreeMap<AccountId, Roster>>>);

impl Rosters {
    pub fn get(&self, account: AccountId) -> Option<Roster> {
        self.0.borrow().get(&account).cloned()
    }

    pub fn certifies(&self, device: &Device) -> bool {
        let rosters = self.0.borrow();
        let roster = rosters.get(&device.principal.account);
        roster.is_some_and(|roster| roster.certifies(device))
    }

    pub fn link(&self, device: &Device) {
        let listed = RosterDevice {
            leaf_hash: device.leaf_hash,
            login_hash: [0; 32],
            name: "phone".into(),
            added_at: NOW / 1_000,
        };
        self.change(&device.principal, |devices| devices.push(listed));
    }

    pub fn unlink(&self, device: &Device) {
        self.change(&device.principal, |devices| {
            devices.retain(|listed| listed.leaf_hash != device.leaf_hash);
        });
    }

    /// Deletes the account.
    pub fn delete(&self, account: AccountId) {
        self.0.borrow_mut().remove(&account);
    }

    /// Signs the next roster. If the root key is another one than before, it starts without
    /// devices.
    fn change(&self, principal: &Principal, change: impl FnOnce(&mut Vec<RosterDevice>)) {
        let old = self.get(principal.account);
        let number = old.as_ref().map_or(0, Roster::number);
        let mut devices = old
            .filter(|roster| roster.principal() == *principal)
            .map_or_else(Vec::new, |roster| roster.devices().to_vec());
        change(&mut devices);
        let roster = Roster::sign(
            &root_of(principal),
            NETWORK,
            principal.account,
            next_number(NOW, number),
            NOW / 1_000,
            devices,
        )
        .expect("cannot sign the roster");
        self.0.borrow_mut().insert(principal.account, roster);
    }
}

/// What the relay keeps for a device in the group.
pub struct Membership {
    /// The commit with which the device joined. It is the first entry that the device may read.
    pub first: u64,
    /// The Welcome that waits for the device, and its epoch.
    pub welcome: Option<(u64, Rc<WelcomeObject>)>,
}

/// The relay's part of one conversation, without retention, rates and replacing.
pub struct Relay {
    pub crypto: Crypto,
    pub checker: Checker,
    pub now: u64,
    pub rosters: Rosters,
    pub policy: ConversationPolicy,
    pub epoch: u64,
    pub group: GroupObject,
    pub log: Vec<LogEntry>,
    /// Who made the commits, by the numbers of their entries.
    pub authors: BTreeMap<u64, Device>,
    /// The entries up to this number are deleted.
    pub trimmed: u64,
    /// The devices in the group.
    pub members: BTreeMap<Device, Membership>,
    /// The accounts that have left and not come back.
    pub left: BTreeSet<AccountId>,
    /// The number of the last entry that says of an account that it has left, or 0.
    pub left_at: u64,
    /// The accounts that accept nobody.
    pub shy: BTreeSet<AccountId>,
}

impl Relay {
    pub fn new(request: &Create, creator: &Device, rosters: &Rosters) -> Self {
        let checker = Checker::new(NETWORK).unwrap();
        let created = checker
            .create(request, creator)
            .expect("the relay refuses the new group");
        assert_eq!(created.conversation, CONVERSATION);
        let creator_reads = Membership {
            first: 1,
            welcome: None,
        };
        Self {
            crypto: Crypto::new(Backend::Libcrux),
            checker,
            now: NOW,
            rosters: rosters.clone(),
            policy: created.policy,
            epoch: 0,
            group: GroupObject {
                sequence: 0,
                group_info: request.group_info.clone(),
                ratchet_tree: request.ratchet_tree.clone(),
            },
            log: Vec::new(),
            authors: BTreeMap::new(),
            trimmed: 0,
            members: BTreeMap::from([(*creator, creator_reads)]),
            left: BTreeSet::new(),
            left_at: 0,
            shy: BTreeSet::new(),
        }
    }

    pub fn head(&self) -> u64 {
        self.log.len() as u64
    }

    fn append(&mut self, event: Event) -> Accepted {
        let accepted = Accepted {
            sequence: self.head() + 1,
            accepted_at: self.now,
        };
        self.log.push(LogEntry {
            sequence: accepted.sequence,
            accepted_at: accepted.accepted_at,
            event,
        });
        accepted
    }

    fn stale(&self) -> Failure {
        Failure::Stale {
            epoch: self.epoch,
            head: self.head(),
        }
    }

    /// The verdict of the crate, without any effect.
    pub fn check(&self, sender: &Device, commit: &Commit) -> Result<NewEpoch, Refusal> {
        self.checker.commit(&self.group, commit, sender, self.now)
    }

    /// What the crate leaves to the relay.
    fn judge(&self, change: &Change, after: u64) -> Answer<()> {
        let certified = |device: &Device| self.rosters.certifies(device);
        let has_left = |device: &Device| self.left.contains(&device.principal.account);
        if change.joined && !certified(&change.committer)
            || !change.joined && has_left(&change.committer)
        {
            return Err(Failure::Forbidden);
        }
        let knows_who_left = change.joined || after >= self.left_at;
        if !knows_who_left || !change.added.iter().all(certified) {
            return Err(self.stale());
        }
        let has_to_go = |device: &Device| !certified(device) || has_left(device);
        if !change.expelled.iter().all(has_to_go) {
            return Err(Failure::invalid(
                "the commit removes a device that may stay",
            ));
        }
        let came_back = change.added.iter().filter(|device| has_left(device));
        let came_back = came_back.map(|device| &device.principal.account);
        let accepted = |account: &AccountId| !self.shy.contains(account);
        if !change.newcomers.iter().chain(came_back).all(accepted) {
            return Err(Failure::Forbidden);
        }
        Ok(())
    }

    /// Carries out a commit.
    pub fn commit(&mut self, sender: &Device, commit: &Commit) -> Answer<Change> {
        let next = self
            .check(sender, commit)
            .map_err(|refusal| refusal.answer(self.epoch, self.head()))?;
        self.judge(&next.change, commit.after)?;
        self.accept(commit, next.epoch, next.ratchet_tree);
        let change = next.change;
        self.policy = change.policy.clone();
        for device in &change.removed {
            self.members.remove(device);
        }
        let first = self.head();
        self.authors.insert(first, change.committer);
        let welcome = Rc::new(WelcomeObject {
            sequence: first,
            welcome: commit.welcome.clone(),
            ratchet_tree: self.group.ratchet_tree.clone(),
        });
        let added = change
            .added
            .iter()
            .map(|device| (*device, Some((self.epoch, Rc::clone(&welcome)))));
        let joined = change.joined.then_some((change.committer, None));
        for (device, welcome) in added.chain(joined) {
            self.left.remove(&device.principal.account);
            self.members.insert(device, Membership { first, welcome });
        }
        for account in &change.newcomers {
            self.left.remove(account);
        }
        Ok(change)
    }

    fn accept(&mut self, commit: &Commit, epoch: u64, ratchet_tree: Vec<u8>) {
        let accepted = self.append(Event::Commit(commit.commit.clone()));
        self.epoch = epoch;
        self.group = GroupObject {
            sequence: accepted.sequence,
            group_info: commit.group_info.clone(),
            ratchet_tree,
        };
    }

    /// The membership of a device to which the relay delivers.
    pub fn member(&self, device: &Device) -> Option<&Membership> {
        self.members
            .get(device)
            .filter(|_| !self.left.contains(&device.principal.account))
            .filter(|_| self.rosters.certifies(device))
    }

    /// The devices to which the relay delivers.
    fn readers(&self) -> impl Iterator<Item = &Device> {
        self.members
            .keys()
            .filter(|device| self.member(device).is_some())
    }

    /// Accepts a message.
    pub fn send(&mut self, sender: &Device, request: &Send) -> Answer<Accepted> {
        let epoch =
            message_epoch(request).map_err(|refusal| refusal.answer(self.epoch, self.head()))?;
        if self.member(sender).is_none() || !self.policy.may_post(&sender.principal) {
            return Err(Failure::Forbidden);
        }
        if epoch != self.epoch {
            return Err(self.stale());
        }
        Ok(self.append(Event::Message(request.message.clone())))
    }

    /// Lets the account of this device leave.
    pub fn leave(&mut self, caller: &Device) -> Answer<()> {
        if matches!(self.policy.kind, Kind::Direct(_)) {
            return Err(Failure::invalid("a direct conversation is closed"));
        }
        let account = caller.principal.account;
        let another_admin = self.readers().any(|device| {
            device.principal.account != account && self.policy.is_admin(&device.principal)
        });
        if self.policy.is_admin(&caller.principal) && !another_admin {
            return Err(Failure::Forbidden);
        }
        if self.left.insert(account) {
            self.left_at = self.append(Event::Left(account)).sequence;
        }
        Ok(())
    }

    /// Takes a device out of the roster of its account.
    pub fn unlink(&mut self, device: &Device) {
        self.rosters.unlink(device);
        self.announce(device.principal.account);
    }

    /// Says that devices of an account are no longer certified.
    pub fn announce(&mut self, account: AccountId) {
        self.append(Event::Directory(account));
    }

    /// Deletes the entries up to this number, and the Welcomes that came with them.
    pub fn trim(&mut self, number: u64) {
        self.trimmed = self.trimmed.max(number);
        for member in self.members.values_mut() {
            if member.first <= self.trimmed {
                member.welcome = None;
            }
        }
    }

    /// Answers an encoded request of a device.
    pub fn answer(&mut self, caller: &Device, request: &[u8]) -> Vec<u8> {
        fn write<O: Operation>(_: O, answer: Answer<O::Output>) -> Vec<u8> {
            O::encode_answer(&answer).expect("cannot encode the answer")
        }
        match Request::decode(request) {
            Err(error) => Failure::from(error).encode().unwrap(),
            Ok(Request::Sync(sync)) => write(sync, Ok(self.sync(caller))),
            Ok(Request::Fetch(fetch)) => {
                let answer = self.fetch(caller, &fetch);
                write(fetch, answer)
            }
            Ok(Request::Download(download)) => {
                let answer = self.download(caller, &download);
                write(download, answer)
            }
            Ok(Request::Commit(commit)) => {
                let answer = self.commit(caller, &commit).map(|_| Accepted {
                    sequence: self.head(),
                    accepted_at: self.now,
                });
                write(commit, answer)
            }
            Ok(Request::Send(send)) => {
                let answer = self.send(caller, &send);
                write(send, answer)
            }
            Ok(Request::Leave(leave)) => {
                let answer = self.leave(caller);
                write(leave, answer)
            }
            Ok(Request::Acknowledge(acknowledge)) => {
                for position in &acknowledge.positions {
                    if let Some(member) = self.members.get_mut(caller)
                        && position.sequence >= member.first
                    {
                        member.welcome = None;
                    }
                }
                write(acknowledge, Ok(()))
            }
            Ok(_) => Failure::Unavailable.encode().unwrap(),
        }
    }

    fn sync(&self, caller: &Device) -> SyncResult {
        let account = caller.principal.account;
        let member = self.member(caller);
        let standing = if member.is_some() {
            Some(Standing::Member)
        } else if self
            .readers()
            .any(|device| device.principal.account == account)
        {
            Some(Standing::Linked)
        } else if self.policy.named(account).is_some() && !self.left.contains(&account) {
            Some(Standing::Invited)
        } else {
            None
        };
        let state = |standing| ConversationState {
            conversation: CONVERSATION,
            epoch: self.epoch,
            head: self.head(),
            first: member.map_or(0, |member| member.first.max(self.trimmed + 1)),
            frozen: false,
            welcome: member.is_some_and(|member| member.welcome.is_some()),
            standing,
        };
        SyncResult {
            roster_number: self
                .rosters
                .get(account)
                .map_or(0, |roster| roster.number()),
            one_time: 0,
            last_resort: 0,
            conversations: standing.map(state).into_iter().collect(),
        }
    }

    fn fetch(&self, caller: &Device, request: &Fetch) -> Answer<Fetched> {
        let member = self.member(caller).ok_or(Failure::NotFound)?;
        let first = member.first.max(self.trimmed + 1);
        if request.after + 1 < first {
            return Err(Failure::Trimmed { first });
        }
        let after = usize::try_from(request.after).unwrap();
        Ok(Fetched {
            entries: fit(self.log.get(after..).unwrap_or_default().to_vec()),
            head: self.head(),
        })
    }

    fn download(&self, caller: &Device, request: &Download) -> Answer<DownloadPart> {
        let (epoch, object) = match request.item {
            Item::Group if self.policy.admits(&caller.principal) => {
                (self.epoch, self.group.encode())
            }
            Item::Group => return Err(Failure::NotFound),
            Item::Welcome => {
                let member = self.member(caller).ok_or(Failure::NotFound)?;
                let (epoch, welcome) = member.welcome.as_ref().ok_or(Failure::NotFound)?;
                (*epoch, welcome.encode())
            }
        };
        Ok(DownloadPart::cut(epoch, &object.unwrap(), request.offset))
    }

    /// The group as OpenMLS reads it, without any check of this crate.
    pub fn public_group(&self) -> Result<PublicGroup, String> {
        PublicGroup::from_external_with_lifetime_policy(
            &self.crypto,
            &MemoryStorage::default(),
            RatchetTreeIn::tls_deserialize_exact(&self.group.ratchet_tree).unwrap(),
            read_group_info(&self.group.group_info),
            ProposalStore::new(),
            LeafNodeLifetimePolicy::Skip,
        )
        .map(|(group, _)| group)
        .map_err(|error| format!("{error:?}"))
    }

    /// The group after this commit, also without any check of this crate.
    pub fn group_after(&self, commit: &[u8]) -> Result<PublicGroup, String> {
        let mut group = self.public_group()?;
        let message = MlsMessageIn::tls_deserialize_exact(commit)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let processed = group
            .process_message_with_lifetime_policy(
                &self.crypto,
                message,
                LeafNodeLifetimePolicy::VerifyAt(self.now / 1_000),
            )
            .map_err(|error| format!("{error:?}"))?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err("not a commit".into());
        };
        group
            .merge_commit(&MemoryStorage::default(), *staged)
            .map_err(|error| format!("{error:?}"))?;
        Ok(group)
    }

    /// The confirmation tag that the group has after this commit.
    pub fn tag_after(&self, commit: &[u8]) -> ConfirmationTag {
        self.group_after(commit).unwrap().confirmation_tag().clone()
    }

    /// Carries out a commit like a relay that relies on OpenMLS alone.
    pub fn commit_naively(&mut self, commit: &Commit) -> Result<(), String> {
        let group = self.group_after(&commit.commit)?;
        let tree = group
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap();
        self.accept(commit, group.group_context().epoch().as_u64(), tree);
        Ok(())
    }
}

/// What a device found in the log.
#[derive(Debug)]
pub enum Read {
    Changed(Change),
    Removed(Change),
    Left(AccountId),
    Directory(AccountId),
    /// A message of this device.
    Sent,
    /// A message of another device, and whether that device has seen the same history.
    Text(Device, String, Comparison),
    /// A message that is of no use, or that nobody can explain.
    Other(Message),
    /// A message that cannot be decrypted.
    Unreadable(Error),
}

/// A device.
pub struct Phone {
    pub kit: Kit,
    pub signer: SignatureKeyPair,
    pub credential: Credential,
    pub device: Device,
    pub group: Option<MlsGroup>,
    /// The number of the last entry that the device has processed.
    pub position: u64,
    pub history: History,
    /// The hashes of the messages that the device sent.
    pub sent: BTreeSet<[u8; 32]>,
}

impl Phone {
    /// A device that the roster of its account lists.
    pub fn new(principal: Principal, rosters: &Rosters) -> Self {
        Self::with(Backend::Libcrux, principal, rosters)
    }

    pub fn with(backend: Backend, principal: Principal, rosters: &Rosters) -> Self {
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        let device = Device::new(principal, signer.public());
        rosters.link(&device);
        Self {
            kit: Kit::new(backend),
            credential: sign_credential(&principal, signer.public()),
            signer,
            device,
            group: None,
            position: 0,
            history: History::new(&[]),
            sent: BTreeSet::new(),
        }
    }

    pub fn client(&self) -> Client<'_, Kit, SignatureKeyPair> {
        Client {
            provider: &self.kit,
            signer: &self.signer,
            leaf_key: self.signer.public(),
            credential: &self.credential,
            network: NETWORK,
        }
    }

    /// The client together with the group.
    pub fn both(&mut self) -> (Client<'_, Kit, SignatureKeyPair>, &mut MlsGroup) {
        let client = Client {
            provider: &self.kit,
            signer: &self.signer,
            leaf_key: self.signer.public(),
            credential: &self.credential,
            network: NETWORK,
        };
        (client, self.group.as_mut().expect("not in the group"))
    }

    pub fn group(&self) -> &MlsGroup {
        self.group.as_ref().expect("not in the group")
    }

    pub fn epoch(&self) -> u64 {
        self.group().epoch().as_u64()
    }

    /// Uses a group from its current epoch on, which started with the entry of this number.
    pub fn start(&mut self, group: MlsGroup, position: u64) {
        self.history = History::new(group.epoch_authenticator().as_slice());
        self.group = Some(group);
        self.position = position;
    }

    pub fn create(&mut self, policy: &ConversationPolicy, rosters: &Rosters) -> Relay {
        let (group, request) = self
            .client()
            .create(CONVERSATION, policy, NOW)
            .expect("cannot create the group");
        self.start(group, 0);
        Relay::new(&request, &self.device, rosters)
    }

    /// A new key package of this device, as the relay hands it out.
    pub fn package(&self) -> Claimed {
        let package = self.client().key_package(NOW).unwrap().package;
        Claimed {
            device: self.device.id(),
            package: Package(package),
        }
    }

    /// Checks a key package of `phone`, at the relay and on this device.
    pub fn check(&self, relay: &Relay, phone: &Phone) -> CheckedPackage {
        let claimed = phone.package();
        relay
            .checker
            .key_package(&claimed.package.0, &phone.device, relay.now)
            .expect("the relay refuses the key package");
        let roster = relay
            .rosters
            .get(phone.device.principal.account)
            .expect("no roster");
        self.client()
            .check_package(&claimed, &roster, relay.now)
            .expect("the device refuses the key package")
    }

    pub fn prepare(&mut self, edit: Edit) -> Result<Commit, Error> {
        let after = self.position;
        let (client, group) = self.both();
        client.commit(group, edit, after, NOW)
    }

    pub fn discard(&mut self) {
        let (client, group) = self.both();
        client.discard(group).unwrap();
    }

    /// Prepares a commit, submits it and applies it from the log.
    pub fn commit(&mut self, relay: &mut Relay, edit: Edit) -> Change {
        self.sync(relay);
        let commit = self.prepare(edit).expect("cannot prepare the commit");
        let change = relay
            .commit(&self.device, &commit)
            .expect("the relay refuses the commit");
        self.sync(relay);
        change
    }

    /// Replaces the keys of this device in the group.
    pub fn refresh(&mut self, relay: &mut Relay) -> Change {
        self.commit(relay, Edit::default())
    }

    pub fn set_policy(&mut self, relay: &mut Relay, policy: &ConversationPolicy) -> Change {
        self.commit(
            relay,
            Edit {
                policy: Some(policy.clone()),
                ..Edit::default()
            },
        )
    }

    pub fn remove(&mut self, relay: &mut Relay, devices: &[Device]) -> Change {
        self.commit(
            relay,
            Edit {
                remove: devices.to_vec(),
                ..Edit::default()
            },
        )
    }

    /// Adds devices, and lets them enter.
    pub fn add(&mut self, relay: &mut Relay, phones: &mut [&mut Phone]) -> Change {
        let add = phones
            .iter()
            .map(|phone| self.check(relay, phone))
            .collect();
        let change = self.commit(
            relay,
            Edit {
                add,
                ..Edit::default()
            },
        );
        for phone in phones {
            phone.enter(relay);
        }
        change
    }

    /// Joins with the Welcome that waits for this device. Returns the device that added it.
    pub fn enter(&mut self, relay: &Relay) -> Device {
        let (_, welcome) = relay.members[&self.device]
            .welcome
            .clone()
            .expect("no Welcome");
        let entered = self
            .client()
            .enter(CONVERSATION, &welcome, &[], 0)
            .expect("cannot enter");
        assert!(!entered.with_last_resort);
        self.start(entered.group, welcome.sequence);
        entered.added_by
    }

    /// Who made a commit that this device cannot process.
    pub fn author(&self, commit: &[u8]) -> Option<Device> {
        self.client().author(self.group(), commit)
    }

    /// Who made the next entry of the log, a commit that this device cannot process.
    pub fn next_author(&self, relay: &Relay) -> Option<Device> {
        match &relay.log[self.position as usize].event {
            Event::Commit(commit) => self.author(commit),
            other => panic!("not a commit: {other:?}"),
        }
    }

    /// Joins by external commit.
    pub fn join(&mut self, relay: &mut Relay) -> Answer<Change> {
        let (mut group, commit) = self
            .client()
            .join(CONVERSATION, &relay.group, 0)
            .expect("cannot prepare the external commit");
        match relay.commit(&self.device, &commit) {
            Ok(change) => {
                self.start(group, relay.head());
                Ok(change)
            }
            Err(failure) => {
                self.client().forget(&mut group).unwrap();
                self.group = None;
                Err(failure)
            }
        }
    }

    /// Loads the group from the storage, as after a transaction that failed.
    pub fn load(&mut self) {
        self.group = self.client().load(CONVERSATION).unwrap();
    }

    /// Encrypts a message without sending it.
    pub fn encrypt(&mut self, text: &str) -> Send {
        let content = Content::new(NOW, self.history.newest(), ContentKind::Text, text.into());
        let (client, group) = self.both();
        let message = client.send(group, &content).expect("cannot encrypt");
        self.sent.insert(message_hash(&message.message));
        message
    }

    pub fn say(&mut self, relay: &mut Relay, text: &str) {
        self.sync(relay);
        let message = self.encrypt(text);
        relay
            .send(&self.device, &message)
            .expect("the relay refuses the message");
    }

    /// Processes one entry as section 10.1 says. An error means that the device cannot go on.
    pub fn read(&mut self, event: &Event) -> Result<Read, Error> {
        Ok(match event {
            Event::Commit(commit) => {
                let (client, group) = self.both();
                match client.read_commit(group, commit)? {
                    Applied::Changed(change) => {
                        self.history = History::new(self.group().epoch_authenticator().as_slice());
                        Read::Changed(change)
                    }
                    Applied::Removed(change) => Read::Removed(change),
                }
            }
            Event::Message(message) => {
                let read = self.read_message(message);
                self.history.push(&message_hash(message));
                read
            }
            Event::Left(account) => Read::Left(*account),
            Event::Directory(account) => Read::Directory(*account),
        })
    }

    fn read_message(&mut self, message: &[u8]) -> Read {
        if self.sent.contains(&message_hash(message)) {
            return Read::Sent;
        }
        let (client, group) = self.both();
        match client.read_message(group, message) {
            Ok(Message::From {
                device,
                content: Some(content),
            }) => {
                let compared = self.history.compare(&content.seen);
                Read::Text(device, content.body.to_string(), compared)
            }
            Ok(other) => Read::Other(other),
            Err(error) => Read::Unreadable(error),
        }
    }

    /// Reads the log up to its end or to the first commit that fails.
    pub fn catch_up(&mut self, relay: &Relay) -> Result<Vec<Read>, Error> {
        let mut read = Vec::new();
        while let Some(entry) = relay.log.get(self.position as usize) {
            read.push(self.read(&entry.event)?);
            self.position = entry.sequence;
        }
        Ok(read)
    }

    pub fn sync(&mut self, relay: &Relay) -> Vec<Read> {
        self.catch_up(relay).expect("cannot read the log")
    }

    /// The texts of other devices that are new in the log. Nobody has a reason for a warning.
    pub fn hear(&mut self, relay: &Relay) -> Vec<String> {
        let mut heard = Vec::new();
        for read in self.sync(relay) {
            match read {
                Read::Text(_, text, compared) => {
                    assert_eq!(compared, Comparison::Same, "a warning without a reason");
                    heard.push(text);
                }
                Read::Other(_) | Read::Unreadable(_) => panic!("{read:?}"),
                _ => {}
            }
        }
        heard
    }

    /// The leaf of a device in this phone's view of the group.
    pub fn leaf_of(&self, device: &Device) -> LeafNodeIndex {
        self.leaves()
            .into_iter()
            .find_map(|(index, found)| (found == *device).then_some(index))
            .expect("the device is not in the group")
    }

    pub fn leaves(&self) -> BTreeMap<LeafNodeIndex, Device> {
        devices_of(self.group().public_group()).unwrap()
    }

    /// The devices in the group that the rosters do not certify.
    pub fn uncertified(&self, rosters: &Rosters) -> Vec<Device> {
        self.leaves()
            .into_values()
            .filter(|device| !rosters.certifies(device))
            .collect()
    }

    pub fn tree(&self) -> Vec<u8> {
        self.group()
            .export_ratchet_tree()
            .tls_serialize_detached()
            .unwrap()
    }
}

/// All of them have the state that the relay has, and they hear each other.
pub fn assert_talk(relay: &mut Relay, phones: &mut [&mut Phone]) {
    for phone in phones.iter_mut() {
        phone.sync(relay);
        assert_eq!(phone.epoch(), relay.epoch);
        assert_eq!(phone.tree(), relay.group.ratchet_tree);
    }
    for speaker in 0..phones.len() {
        let text = format!("hello from {speaker}");
        phones[speaker].say(relay, &text);
        for (listener, phone) in phones.iter_mut().enumerate() {
            let heard = phone.hear(relay);
            if listener == speaker {
                assert!(heard.is_empty());
            } else {
                assert_eq!(heard, [text.as_str()]);
            }
        }
    }
}

/// Reads a key package without the checks of this crate.
pub fn read_key_package(bytes: &[u8]) -> KeyPackage {
    let MlsMessageBodyIn::KeyPackage(package) = MlsMessageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .extract()
    else {
        panic!("not a key package");
    };
    package
        .validate_with_lifetime_policy(
            &Crypto::new(Backend::Rust),
            ProtocolVersion::Mls10,
            LeafNodeLifetimePolicy::VerifyAt(NOW / 1_000),
        )
        .unwrap()
}

pub fn read_group_info(bytes: &[u8]) -> VerifiableGroupInfo {
    let MlsMessageBodyIn::GroupInfo(info) = MlsMessageIn::tls_deserialize_exact(bytes)
        .unwrap()
        .extract()
    else {
        panic!("not a group information");
    };
    info
}

/// Parts of a group information that a forger replaces.
#[derive(Default)]
pub struct Forgery {
    pub context: Option<GroupContext>,
    /// Without any extension, so without the external key.
    pub bare: bool,
    /// With one extension more.
    pub ballast: bool,
    pub external_pub: Option<Vec<u8>>,
    pub signer_index: Option<LeafNodeIndex>,
}

/// A group information with replaced parts and a good signature by `signer`.
pub fn forge_group_info(
    bytes: &[u8],
    confirmation_tag: &ConfirmationTag,
    forgery: Forgery,
    signer: &SignatureKeyPair,
) -> Vec<u8> {
    let info = read_group_info(bytes);
    let mut extensions: Vec<Extension> = info.extensions().iter().cloned().collect();
    if forgery.bare {
        extensions.clear();
    }
    if let Some(key) = forgery.external_pub {
        extensions = vec![Extension::ExternalPub(ExternalPubExtension::new(
            key.into(),
        ))];
    }
    if forgery.ballast {
        extensions.push(Extension::Unknown(0xF0F0, UnknownExtension(vec![1])));
    }
    let extensions = Extensions::from_vec(extensions).unwrap();
    let context = forgery
        .context
        .unwrap_or_else(|| info.group_context().clone());
    let build = |signature: Vec<u8>| {
        VerifiableGroupInfo::new(
            context.clone(),
            extensions.clone(),
            confirmation_tag.clone(),
            forgery.signer_index.unwrap_or(info.signer()),
            signature.into(),
        )
    };
    let content = build(Vec::new()).unsigned_payload().unwrap();
    let to_sign = SignContent::new("GroupInfoTBS", content.into())
        .tls_serialize_detached()
        .unwrap();
    let signed = build(signer.sign(&to_sign).unwrap());
    // Version 1.0 and the wire format of a group information.
    let mut message = bytes[..4].to_vec();
    message.extend(signed.tls_serialize_detached().unwrap());
    message
}
