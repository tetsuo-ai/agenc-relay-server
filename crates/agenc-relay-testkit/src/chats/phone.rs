//! People and their devices, with real keys and real groups. They write requests and read what the
//! relay answers; how that travels is for the test to decide.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_conversations::client::{Applied, CheckedPackage, Client, Edit, Error, Message};
use agenc_relay_conversations::identity::{
    ConversationId, Credential, Device, Fingerprint, Principal, Roster, RosterDevice, next_number,
};
use agenc_relay_conversations::link::{LinkApproved, LinkRequest, LinkSecret};
use agenc_relay_conversations::message::{
    Comparison, Content, ContentKind, History, Seen, message_hash,
};
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_conversations::rules::{SUITE, devices_of, policy_of};
use agenc_relay_conversations::service::{
    Claimed, Commit, Create, Event, GroupObject, LinkOpen, LogEntry, Package, PutPackages, Send,
    WelcomeObject,
};
use agenc_relay_crypto::{SealingKey, SigningKey};
use agenc_relay_types::{AccountId, NetworkId};
use openmls::prelude::{KeyPackageRef, MlsGroup};
use openmls_basic_credential::SignatureKeyPair;
use openmls_libcrux_crypto::Provider;

/// Somebody with the root key of an account.
pub struct Person {
    network: NetworkId,
    account: AccountId,
    root: SigningKey,
    number: u64,
}

impl Person {
    /// The owner of an account. The same seed gives the same root key.
    #[must_use]
    pub fn new(network: NetworkId, account: AccountId, seed: u64) -> Self {
        Self {
            network,
            account,
            root: root_key(seed),
            number: 0,
        }
    }

    /// The account and its root key.
    #[must_use]
    pub fn principal(&self) -> Principal {
        Principal {
            account: self.account,
            root: self.root(),
        }
    }

    /// The fingerprint of the root key.
    #[must_use]
    pub fn root(&self) -> Fingerprint {
        self.root.public_key().fingerprint()
    }

    /// The network of the account.
    #[must_use]
    pub const fn network(&self) -> NetworkId {
        self.network
    }

    /// Takes another root key. The rosters go on counting.
    pub fn renew(&mut self, seed: u64) {
        self.root = root_key(seed);
    }

    /// Accepts the device with this leaf key into the account.
    #[must_use]
    pub fn credential(&self, leaf_key: &[u8]) -> Credential {
        let credential = Credential::sign(&self.root, self.network, self.account, leaf_key);
        credential.expect("the root key signs the leaf key")
    }

    /// Signs the next roster, with these devices. `now` is the time in Unix milliseconds.
    pub fn sign_roster<'a>(
        &mut self,
        devices: impl IntoIterator<Item = &'a Phone>,
        now: u64,
    ) -> Roster {
        self.sign_entries(devices.into_iter().map(Phone::entry).collect(), now)
    }

    /// Signs the next roster, with these entries.
    pub fn sign_entries(&mut self, devices: Vec<RosterDevice>, now: u64) -> Roster {
        self.number = next_number(now, self.number);
        self.sign(self.number, devices, now)
    }

    /// Signs a roster with any number.
    pub fn sign_roster_with<'a>(
        &self,
        number: u64,
        devices: impl IntoIterator<Item = &'a Phone>,
        now: u64,
    ) -> Roster {
        self.sign(number, devices.into_iter().map(Phone::entry).collect(), now)
    }

    fn sign(&self, number: u64, devices: Vec<RosterDevice>, now: u64) -> Roster {
        let (network, second) = (self.network, now / 1_000);
        Roster::sign(&self.root, network, self.account, number, second, devices)
            .expect("the roster is signed")
    }

    /// Hands the account to the new device whose code is `secret`. The roster lists it already.
    #[must_use]
    pub fn approve(
        &self,
        secret: &LinkSecret,
        request: &LinkRequest,
        roster: &Roster,
    ) -> LinkApproved {
        let approved = secret.approve(request, &self.root, roster);
        approved.expect("the link is approved")
    }
}

/// What a phone knows of a conversation.
struct Chat {
    group: MlsGroup,
    /// The number of the last entry that it has read.
    position: u64,
    history: History,
    /// The hashes of its own messages.
    sent: BTreeSet<[u8; 32]>,
}

/// What an entry of a log says to a phone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Heard {
    /// A message of another device, and whether the two agree on the messages before it.
    Text(Device, String, Comparison),
    /// Its own message.
    Own,
    /// A message that it cannot read.
    Unreadable,
    /// A message of a device that may not write here. It is not shown.
    NotPermitted(Device),
    /// The group is in its next epoch.
    Changed,
    /// The device is no longer in the group.
    Removed,
    /// An account has left.
    Left(AccountId),
    /// An account has lost a device.
    Directory(AccountId),
}

/// A device of a person.
pub struct Phone {
    network: NetworkId,
    provider: Provider,
    signer: SignatureKeyPair,
    login_key: SigningKey,
    credential: Credential,
    device: Device,
    added_at: u64,
    last_resort: Vec<KeyPackageRef>,
    chats: BTreeMap<ConversationId, Chat>,
}

impl Phone {
    /// A new device. Its person has to put it on a roster.
    #[must_use]
    pub fn new(person: &Person, now: u64) -> Self {
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).expect("a leaf key");
        let leaf_key = signer.public();
        Self {
            network: person.network,
            provider: Provider::new().expect("cryptography"),
            login_key: SigningKey::generate().expect("a login key"),
            credential: person.credential(leaf_key),
            device: Device::new(person.principal(), leaf_key),
            signer,
            added_at: now / 1_000,
            last_resort: Vec::new(),
            chats: BTreeMap::new(),
        }
    }

    /// The device as other members see it.
    #[must_use]
    pub const fn device(&self) -> Device {
        self.device
    }

    /// The key with which the device logs in.
    #[must_use]
    pub const fn login_key(&self) -> &SigningKey {
        &self.login_key
    }

    /// Asks for the account of a person who has another device. `secret` is the code that the new
    /// device shows; with the key it opens the answer.
    #[must_use]
    pub fn open_link(&self, secret: &LinkSecret) -> (SealingKey, LinkOpen) {
        let seal_key = SealingKey::generate().expect("a key for the link");
        let leaf_key = Box::<[u8]>::from(self.signer.public());
        let request = LinkRequest::new(
            self.network,
            self.login_key.public_key(),
            leaf_key.try_into().expect("a leaf key"),
            seal_key.public_key().expect("the public key"),
        );
        let request_mac = secret
            .request_mac(&request)
            .expect("the code of the request");
        let open = LinkOpen {
            link: secret.id(),
            request,
            request_mac,
        };
        (seal_key, open)
    }

    /// How a roster lists the device.
    #[must_use]
    pub fn entry(&self) -> RosterDevice {
        let (leaf_key, login_key) = (self.signer.public(), self.login_key.public_key());
        RosterDevice::new(leaf_key, &login_key, "phone".to_owned(), self.added_at)
    }

    fn client(&self) -> Client<'_, Provider, SignatureKeyPair> {
        Client {
            provider: &self.provider,
            signer: &self.signer,
            leaf_key: self.signer.public(),
            credential: &self.credential,
            network: self.network,
        }
    }

    fn chat(&mut self, id: ConversationId) -> (Client<'_, Provider, SignatureKeyPair>, &mut Chat) {
        let client = Client {
            provider: &self.provider,
            signer: &self.signer,
            leaf_key: self.signer.public(),
            credential: &self.credential,
            network: self.network,
        };
        let chat = self.chats.get_mut(&id);
        (client, chat.expect("the phone is not in the group"))
    }

    fn start(&mut self, id: ConversationId, group: MlsGroup, position: u64) {
        let history = History::new(group.epoch_authenticator().as_slice());
        let chat = Chat {
            group,
            position,
            history,
            sent: BTreeSet::new(),
        };
        self.chats.insert(id, chat);
    }

    // Key packages.

    /// New key packages: so many for one use, and perhaps one as the last resort.
    pub fn packages(&mut self, one_time: usize, with_last_resort: bool, now: u64) -> PutPackages {
        let make = |_| self.client().key_package(now).expect("a key package");
        let one_time: Vec<_> = (0..one_time).map(make).collect();
        let last_resort = with_last_resort.then(|| make(0));
        let references = last_resort.iter().map(|package| package.reference.clone());
        let references: Vec<_> = references.collect();
        self.last_resort.extend(references);
        let one_time = one_time.into_iter();
        PutPackages {
            last_resort: last_resort.map_or(Vec::new(), |package| package.package),
            one_time: one_time.map(|package| Package(package.package)).collect(),
        }
    }

    /// Checks a key package that the relay handed out.
    pub fn check(
        &self,
        claimed: &Claimed,
        roster: &Roster,
        now: u64,
    ) -> Result<CheckedPackage, Error> {
        self.client().check_package(claimed, roster, now)
    }

    // Conversations.

    /// The conversations in whose groups the phone believes to be.
    pub fn conversations(&self) -> impl Iterator<Item = ConversationId> {
        self.chats.keys().copied()
    }

    /// Whether the phone believes to be in the group.
    #[must_use]
    pub fn is_in(&self, id: ConversationId) -> bool {
        self.chats.contains_key(&id)
    }

    /// The number of the last entry that the phone has read, or 0.
    #[must_use]
    pub fn position(&self, id: ConversationId) -> u64 {
        self.chats.get(&id).map_or(0, |chat| chat.position)
    }

    /// The epoch of its group.
    #[must_use]
    pub fn epoch(&self, id: ConversationId) -> Option<u64> {
        self.chats.get(&id).map(|chat| chat.group.epoch().as_u64())
    }

    /// What the conversation is, as its group says.
    #[must_use]
    pub fn policy(&self, id: ConversationId) -> Option<ConversationPolicy> {
        let group = self.chats.get(&id)?.group.public_group();
        policy_of(group.group_context()).ok()
    }

    /// What it has read in the epoch of its group. All members have the same after the same entry.
    #[must_use]
    pub fn seen(&self, id: ConversationId) -> Option<Seen> {
        self.chats.get(&id).map(|chat| chat.history.newest())
    }

    /// The devices in its group.
    #[must_use]
    pub fn devices(&self, id: ConversationId) -> Vec<Device> {
        let group = self.chats.get(&id).map(|chat| chat.group.public_group());
        let devices = group.and_then(|group| devices_of(group).ok());
        devices
            .into_iter()
            .flat_map(BTreeMap::into_values)
            .collect()
    }

    /// Creates a group. The phone is in it at once; if the relay refuses it, the phone
    /// [forgets](Self::forget) it.
    pub fn create(&mut self, policy: &ConversationPolicy, now: u64) -> (ConversationId, Create) {
        let id = ConversationId::generate().expect("a random number");
        (id, self.create_as(id, policy, now))
    }

    /// Creates a group with this ID.
    pub fn create_as(
        &mut self,
        id: ConversationId,
        policy: &ConversationPolicy,
        now: u64,
    ) -> Create {
        let created = self.client().create(id, policy, now);
        let (group, request) = created.expect("a group");
        self.start(id, group, 0);
        request
    }

    /// Prepares a commit. It counts when it comes back in the log.
    pub fn commit(&mut self, id: ConversationId, edit: Edit, now: u64) -> Result<Commit, Error> {
        let (client, chat) = self.chat(id);
        client.commit(&mut chat.group, edit, chat.position, now)
    }

    /// Drops a commit that the relay refused.
    pub fn discard(&mut self, id: ConversationId) {
        let (client, chat) = self.chat(id);
        let discarded = client.discard(&mut chat.group);
        discarded.expect("the commit is dropped");
    }

    /// Joins by external commit. When the relay has accepted it, the phone needs the
    /// [number](Self::start_after) of the entry; if the relay refuses it, the phone
    /// [forgets](Self::forget) the group.
    pub fn join(&mut self, id: ConversationId, object: &GroupObject) -> Result<Commit, Error> {
        let known = self.epoch(id).unwrap_or(0);
        let (group, commit) = self.client().join(id, object, known)?;
        self.start(id, group, object.sequence);
        Ok(commit)
    }

    /// Reads a group without joining it.
    pub fn preview(
        &self,
        id: ConversationId,
        object: &GroupObject,
    ) -> Result<ConversationPolicy, Error> {
        let preview = self.client().preview(id, object)?;
        Ok(preview.policy)
    }

    /// Skips the entries up to this one: the commit with which the phone joined.
    pub fn start_after(&mut self, id: ConversationId, sequence: u64) {
        self.chat(id).1.position = sequence;
    }

    /// Joins with a Welcome.
    pub fn enter(&mut self, id: ConversationId, object: &WelcomeObject) -> Result<(), Error> {
        let known = self.epoch(id).unwrap_or(0);
        let entered = self.client().enter(id, object, &self.last_resort, known)?;
        self.start(id, entered.group, object.sequence);
        Ok(())
    }

    /// Deletes what it knows of a conversation.
    pub fn forget(&mut self, id: ConversationId) {
        if let Some(mut chat) = self.chats.remove(&id) {
            let forgotten = self.client().forget(&mut chat.group);
            forgotten.expect("the group is deleted");
        }
    }

    /// Encrypts a message.
    pub fn say(&mut self, id: ConversationId, text: &str, now: u64) -> Send {
        let (client, chat) = self.chat(id);
        let seen = chat.history.newest();
        let content = Content::new(now, seen, ContentKind::Text, text.to_owned());
        let message = client.send(&mut chat.group, &content);
        let message = message.expect("an encrypted message");
        chat.sent.insert(message_hash(&message.message));
        message
    }

    /// Reads the next entry of the log. An error means that the phone cannot go on in this group.
    pub fn read(&mut self, id: ConversationId, entry: &LogEntry) -> Result<Heard, Error> {
        let (client, chat) = self.chat(id);
        assert_eq!(entry.sequence, chat.position + 1, "an entry is missing");
        let heard = match &entry.event {
            Event::Commit(commit) => match client.read_commit(&mut chat.group, commit)? {
                Applied::Changed(_) => {
                    chat.history = History::new(chat.group.epoch_authenticator().as_slice());
                    Heard::Changed
                }
                Applied::Removed(_) => Heard::Removed,
            },
            Event::Message(message) => {
                let hash = message_hash(message);
                let heard = if chat.sent.contains(&hash) {
                    Heard::Own
                } else {
                    read_message(&client, chat, message)
                };
                chat.history.push(&hash);
                heard
            }
            Event::Left(account) => Heard::Left(*account),
            Event::Directory(account) => Heard::Directory(*account),
        };
        chat.position = entry.sequence;
        if heard == Heard::Removed {
            self.forget(id);
        }
        Ok(heard)
    }
}

fn read_message(
    client: &Client<'_, Provider, SignatureKeyPair>,
    chat: &mut Chat,
    message: &[u8],
) -> Heard {
    match client.read_message(&mut chat.group, message) {
        Ok(Message::From {
            device,
            content: Some(content),
        }) => {
            let agreed = chat.history.compare(&content.seen);
            Heard::Text(device, content.body.to_string(), agreed)
        }
        Ok(Message::NotPermitted { device }) => Heard::NotPermitted(device),
        _ => Heard::Unreadable,
    }
}

fn root_key(seed: u64) -> SigningKey {
    let mut bytes = [0; 64];
    let (start, _) = bytes.split_at_mut(8);
    start.copy_from_slice(&seed.to_be_bytes());
    SigningKey::from_seed(&bytes)
}
