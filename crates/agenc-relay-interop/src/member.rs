//! A device that takes part in conversations with mls-rs.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::{ConversationId, Device, Roster, RosterDevice};
use agenc_relay_conversations::message::{Content, ContentKind, History, Seen, message_hash};
use agenc_relay_conversations::policy::{ConversationPolicy, Kind, PostingRule};
use agenc_relay_conversations::service::{
    Claimed, Commit, Create, Event, GroupObject, LogEntry, Package, PutPackages, Send,
    WelcomeObject,
};
use agenc_relay_crypto::SigningKey;
use agenc_relay_testkit::chats::{Heard, Person};
use agenc_relay_types::NetworkId;
use mls_rs::client_builder::{BaseConfig, WithCryptoProvider, WithIdentityProvider, WithMlsRules};
use mls_rs::crypto::HpkePublicKey;
use mls_rs::group::{
    CommitEffect, ContentType, ExportedTree, LeafNode, LeafNodeSource, ReceivedMessage, Sender,
};
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::BasicCredential;
use mls_rs::mls_rs_codec::{self, MlsDecode as _, byte_vec};
use mls_rs::time::MlsTime;
use mls_rs::{
    CipherSuiteProvider as _, Client, ExtensionList, Group, MlsMessage, MlsMessageDescription,
    ProtocolVersion,
};

use crate::identity::{Credentials, device_of};
use crate::party::{Error, Party, Plan};
use crate::provider::{SUITE, Suite};
use crate::rules::{
    POLICY, Rules, Violation, check_group, check_leaf, context_extensions, policy_of,
};

/// A key package is valid so long, from an hour before it is made.
const PACKAGE_LIFETIME: Duration = Duration::from_secs(84 * 24 * 60 * 60);
const HOUR_MILLISECONDS: u64 = 60 * 60 * 1_000;
/// One commit adds at most so many devices.
const MAX_ADDED: usize = 16;
/// The ciphertext of a message has a multiple of this many bytes.
const PADDING_BYTES: usize = 256;

type Config =
    WithMlsRules<Rules, WithIdentityProvider<Credentials, WithCryptoProvider<Suite, BaseConfig>>>;

/// A device of a person.
///
/// It keeps the private keys of all its key packages, also of those for one use: mls-rs deletes
/// them when it writes a group to its storage, and this device does not store its groups.
pub struct Member {
    network: NetworkId,
    client: Client<Config>,
    login_key: SigningKey,
    device: Device,
    entry: RosterDevice,
    chats: BTreeMap<ConversationId, Chat>,
}

/// What a device knows of a conversation.
struct Chat {
    group: Group<Config>,
    /// The number of the last entry that it has read.
    position: u64,
    history: History,
    /// The hashes of its own messages.
    sent: BTreeSet<[u8; 32]>,
}

impl Member {
    fn chat(&mut self, id: ConversationId) -> Result<&mut Chat, Error> {
        let chat = self.chats.get_mut(&id);
        chat.ok_or_else(|| Error::other("the device is not in the group"))
    }

    /// Begins with a group that the device has entered, after the checks of section 6.6.
    fn start(
        &mut self,
        id: ConversationId,
        group: Group<Config>,
        position: u64,
    ) -> Result<(), Error> {
        let known = self.epoch(id);
        if group.group_id() != id.as_bytes()
            || known.is_some_and(|known| group.current_epoch() <= known)
        {
            return Err(Error::WrongGroup);
        }
        check_group(group.context(), &group.roster(), self.network)?;
        let chat = Chat {
            history: History::new(&group.epoch_authenticator()?),
            group,
            position,
            sent: BTreeSet::new(),
        };
        self.chats.insert(id, chat);
        Ok(())
    }

    /// Reads a key package that the relay handed out: it has to be one of a certified device, and
    /// valid now, but not for too long. mls-rs checks the rest when the package goes into a commit.
    fn read_package(claimed: &Claimed, roster: &Roster, now: u64) -> Result<MlsMessage, Error> {
        let package = &claimed.package.0;
        let leaf = leaf_in(package).map_err(Error::other)?;
        let device = device_of(&leaf.signing_identity)?;
        if device.id() != claimed.device || !roster.certifies(&device) {
            return Err(Error::other("the device is not certified"));
        }
        let LeafNodeSource::KeyPackage(lifetime) = leaf.leaf_node_source else {
            return Err(Violation::Form.into());
        };
        let end = lifetime.not_after.seconds_since_epoch();
        let length = end.checked_sub(lifetime.not_before.seconds_since_epoch());
        if lifetime.not_after <= at(now)
            || length.is_none_or(|length| length > PACKAGE_LIFETIME.as_secs())
        {
            return Err(Error::other(
                "the key package has expired or is valid for too long",
            ));
        }
        Ok(MlsMessage::from_bytes(package)?)
    }
}

impl Party for Member {
    fn new(person: &Person, now: u64) -> Result<Self, Error> {
        let (secret, public) = Suite.signature_key_generate().map_err(Error::other)?;
        let credential = person.credential(&public).encode();
        let credential = BasicCredential::new(credential.map_err(Error::other)?);
        let login_key = SigningKey::generate().map_err(Error::other)?;
        let device = Device::new(person.principal(), &public);
        let entry = RosterDevice::new(
            &public,
            &login_key.public_key(),
            "second".to_owned(),
            now / 1_000,
        );
        let client = Client::builder()
            .crypto_provider(Suite)
            .identity_provider(Credentials {
                network: person.network(),
            })
            .mls_rules(Rules)
            .protocol_version(ProtocolVersion::MLS_10)
            .extension_type(POLICY)
            .key_package_lifetime(PACKAGE_LIFETIME)
            .signing_identity(
                SigningIdentity::new(credential.into_credential(), public),
                secret,
                SUITE,
            )
            .build();
        Ok(Self {
            network: person.network(),
            client,
            login_key,
            device,
            entry,
            chats: BTreeMap::new(),
        })
    }

    fn device(&self) -> Device {
        self.device
    }

    fn login_key(&self) -> &SigningKey {
        &self.login_key
    }

    fn entry(&self) -> RosterDevice {
        self.entry.clone()
    }

    fn packages(
        &mut self,
        one_time: usize,
        with_last_resort: bool,
        now: u64,
    ) -> Result<PutPackages, Error> {
        let make = || {
            let none = ExtensionList::new();
            self.client
                .generate_key_package_message(none.clone(), none, Some(an_hour_before(now)))?
                .to_bytes()
        };
        let mut packages = PutPackages {
            last_resort: Vec::new(),
            one_time: Vec::new(),
        };
        for _ in 0..one_time {
            packages.one_time.push(Package(make()?));
        }
        if with_last_resort {
            packages.last_resort = make()?;
        }
        Ok(packages)
    }

    fn is_in(&self, id: ConversationId) -> bool {
        self.chats.contains_key(&id)
    }

    fn position(&self, id: ConversationId) -> u64 {
        self.chats.get(&id).map_or(0, |chat| chat.position)
    }

    fn epoch(&self, id: ConversationId) -> Option<u64> {
        self.chats.get(&id).map(|chat| chat.group.current_epoch())
    }

    fn policy(&self, id: ConversationId) -> Option<ConversationPolicy> {
        self.chats.get(&id)?.policy().ok()
    }

    fn devices(&self, id: ConversationId) -> Vec<Device> {
        let chat = self.chats.get(&id);
        let leaves = chat
            .into_iter()
            .flat_map(|chat| chat.group.roster().members());
        leaves
            .filter_map(|member| device_of(&member.signing_identity).ok())
            .collect()
    }

    fn seen(&self, id: ConversationId) -> Option<Seen> {
        self.chats.get(&id).map(|chat| chat.history.newest())
    }

    fn create(
        &mut self,
        policy: &ConversationPolicy,
        now: u64,
    ) -> Result<(ConversationId, Create), Error> {
        let id = ConversationId::generate().map_err(Error::other)?;
        let group = self.client.create_group_with_id(
            id.as_bytes().to_vec(),
            context_extensions(policy)?,
            ExtensionList::new(),
            Some(an_hour_before(now)),
        )?;
        let create = Create {
            group_info: group_information(&group)?,
            ratchet_tree: group.export_tree().to_bytes()?,
        };
        self.start(id, group, 0)?;
        Ok((id, create))
    }

    fn commit(&mut self, id: ConversationId, plan: &Plan<'_>, now: u64) -> Result<Commit, Error> {
        if plan.add.len() > MAX_ADDED {
            return Err(Error::other("a commit adds at most 16 devices"));
        }
        let after = self.position(id);
        let group = &mut self.chat(id)?.group;
        let mut leaves = Vec::new();
        for device in &plan.remove {
            leaves.push(leaf_of(group, device)?);
        }
        let mut commit = group.commit_builder().commit_time(at(now));
        for leaf in leaves {
            commit = commit.remove_member(leaf)?;
        }
        for (claimed, roster) in &plan.add {
            commit = commit.add_member(Self::read_package(claimed, roster, now)?)?;
        }
        if let Some(policy) = &plan.policy {
            commit = commit.set_group_context_ext(context_extensions(policy)?)?;
        }
        let commit = commit.build()?;
        let group_info = commit.external_commit_group_info();
        let group_info = group_info.ok_or_else(|| Error::other("no group information"))?;
        // There is one Welcome for all, or none.
        let welcome = commit.welcome_messages().first();
        Ok(Commit {
            conversation: id,
            after,
            commit: commit.commit_message().to_bytes()?,
            group_info: group_info.to_bytes()?,
            welcome: welcome.map_or(Ok(Vec::new()), MlsMessage::to_bytes)?,
        })
    }

    fn discard(&mut self, id: ConversationId) {
        if let Some(chat) = self.chats.get_mut(&id) {
            chat.group.clear_pending_commit();
        }
    }

    fn join(&mut self, id: ConversationId, object: &GroupObject) -> Result<Commit, Error> {
        let tree = read_tree(&object.ratchet_tree)?;
        let own_key = &self.client.signing_identity()?.0.signature_key;
        // The device may have lost its state while its old leaf is still there.
        let old = tree.roster().members_iter().find_map(|leaf| {
            (leaf.signing_identity.signature_key == *own_key).then_some(leaf.index)
        });

        let mut joining = self.client.external_commit_builder()?.with_tree_data(tree);
        if let Some(leaf) = old {
            joining = joining.with_removal(leaf);
        }
        let (group, commit) = joining.build(MlsMessage::from_bytes(&object.group_info)?)?;
        let commit = Commit {
            conversation: id,
            after: object.sequence,
            commit: commit.to_bytes()?,
            group_info: group_information(&group)?,
            welcome: Vec::new(),
        };
        self.start(id, group, object.sequence)?;
        Ok(commit)
    }

    fn start_after(&mut self, id: ConversationId, sequence: u64) {
        if let Some(chat) = self.chats.get_mut(&id) {
            chat.position = sequence;
        }
    }

    fn enter(&mut self, id: ConversationId, object: &WelcomeObject) -> Result<(), Error> {
        let welcome = MlsMessage::from_bytes(&object.welcome)?;
        let tree = read_tree(&object.ratchet_tree)?;
        let (group, _) = self.client.join_group(Some(tree), &welcome, None)?;
        self.start(id, group, object.sequence)
    }

    fn forget(&mut self, id: ConversationId) {
        self.chats.remove(&id);
    }

    fn say(&mut self, id: ConversationId, text: &str, now: u64) -> Result<Send, Error> {
        let chat = self.chat(id)?;
        let seen = chat.history.newest();
        let content = Content::new(now, seen, ContentKind::Text, text.to_owned()).encode();
        let content = content.map_err(Error::other)?;
        let message = chat.group.encrypt_application_message(&content, Vec::new());
        let message = message?.to_bytes()?;
        chat.sent.insert(message_hash(&message));
        Ok(Send {
            conversation: id,
            message,
        })
    }

    fn read(&mut self, id: ConversationId, entry: &LogEntry) -> Result<Heard, Error> {
        let chat = self.chat(id)?;
        let heard = match &entry.event {
            Event::Commit(commit) => chat.read_commit(commit)?,
            Event::Message(message) => chat.read_message(message),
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

impl Chat {
    fn policy(&self) -> Result<ConversationPolicy, Violation> {
        policy_of(&self.group.context().extensions)
    }

    /// Processes a commit. If it is the commit that waits, mls-rs takes that one.
    fn read_commit(&mut self, commit: &[u8]) -> Result<Heard, Error> {
        let commit = MlsMessage::from_bytes(commit)?;
        self.check_author(&commit)?;
        let ReceivedMessage::Commit(commit) = self.group.process_incoming_message(commit)? else {
            return Err(Violation::Form.into());
        };
        match commit.effect {
            CommitEffect::NewEpoch(_) => {
                self.history = History::new(&self.group.epoch_authenticator()?);
                Ok(Heard::Changed)
            }
            CommitEffect::Removed { .. } => Ok(Heard::Removed),
            CommitEffect::ReInit(_) => Err(Violation::Proposals.into()),
        }
    }

    /// What the [rules](Rules) do not see: the form of the message and the leaf of the committer.
    fn check_author(&self, commit: &MlsMessage) -> Result<(), Violation> {
        let MlsMessageDescription::PublicProtocolMessage {
            content_type: ContentType::Commit,
            authenticated_data: [],
            sender,
            ..
        } = commit.description()
        else {
            return Err(Violation::Form);
        };
        let Some(leaf) = commit.commit_path_leaf_node() else {
            return Ok(());
        };
        check_leaf(&leaf.capabilities, &leaf.extensions)?;
        if let Sender::Member(index) = sender
            && let Some(member) = self.group.member_at_index(index)
            && member.signing_identity != leaf.signing_identity
        {
            return Err(Violation::Committer);
        }
        Ok(())
    }

    /// Reads a message, and counts it in the history whatever it is.
    fn read_message(&mut self, message: &[u8]) -> Heard {
        let hash = message_hash(message);
        let heard = if self.sent.contains(&hash) {
            Heard::Own
        } else {
            self.decrypt(message).unwrap_or(Heard::Unreadable)
        };
        self.history.push(&hash);
        heard
    }

    fn decrypt(&mut self, bytes: &[u8]) -> Result<Heard, Error> {
        let message = MlsMessage::from_bytes(bytes)?;
        // mls-rs would follow a commit or a proposal, too.
        let is_message = matches!(
            message.description(),
            MlsMessageDescription::PrivateProtocolMessage {
                content_type: ContentType::Application,
                ..
            }
        );
        if !is_message || !is_padded(bytes) {
            return Err(Violation::Form.into());
        }
        let ReceivedMessage::ApplicationMessage(message) =
            self.group.process_incoming_message(message)?
        else {
            return Err(Violation::Form.into());
        };
        if !message.authenticated_data.is_empty() {
            return Err(Violation::Form.into());
        }
        let sender = self
            .group
            .roster()
            .member_with_index(message.sender_index)?;
        let sender = device_of(&sender.signing_identity)?;
        // In some channels only admins write. The relay knows who sent a message, but not whose it
        // is.
        if let Kind::Channel(channel) = self.policy()?.kind
            && channel.posting == PostingRule::Admins
            && !self.policy()?.is_admin(&sender.principal)
        {
            return Ok(Heard::NotPermitted(sender));
        }
        let content = Content::decode(message.data()).map_err(Error::other)?;
        let agreed = self.history.compare(&content.seen);
        Ok(Heard::Text(sender, content.body.to_string(), agreed))
    }
}

/// The group information with which others join by themselves. Its only extension is the external
/// key.
fn group_information(group: &Group<Config>) -> Result<Vec<u8>, Error> {
    Ok(group
        .group_info_message_allowing_ext_commit(false)?
        .to_bytes()?)
}

fn leaf_of(group: &Group<Config>, device: &Device) -> Result<u32, Error> {
    let mut members = group.roster().members_iter();
    let member = members.find(|member| device_of(&member.signing_identity) == Ok(*device));
    let member = member.ok_or_else(|| Error::other("the device has no leaf"))?;
    Ok(member.index)
}

fn read_tree(bytes: &[u8]) -> Result<ExportedTree<'static>, Error> {
    let tree = ExportedTree::from_bytes(bytes)?;
    if tree.byte_size() != bytes.len() {
        return Err(Error::other("there is something behind the tree"));
    }
    Ok(tree)
}

/// The leaf in a key package. mls-rs does not show it.
fn leaf_in(package: &[u8]) -> Result<LeafNode, mls_rs_codec::Error> {
    let mut rest = package;
    // The version, the format, the version again, the suite and the init key stand before it.
    <((u16, u16), (u16, u16))>::mls_decode(&mut rest)?;
    HpkePublicKey::mls_decode(&mut rest)?;
    LeafNode::mls_decode(&mut rest)
}

/// Whether the ciphertext of a message is padded (section 6.1). mls-rs does not show it.
fn is_padded(message: &[u8]) -> bool {
    ciphertext_of(message).is_ok_and(|ciphertext| ciphertext.len().is_multiple_of(PADDING_BYTES))
}

/// The last field of a `PrivateMessage`.
fn ciphertext_of(message: &[u8]) -> Result<Vec<u8>, mls_rs_codec::Error> {
    let mut rest = message;
    // The version, the format, the group, the epoch, the kind, the additional data and the sender
    // stand before it.
    <(u16, u16)>::mls_decode(&mut rest)?;
    byte_vec::mls_decode::<Vec<u8>>(&mut rest)?;
    <(u64, u8)>::mls_decode(&mut rest)?;
    byte_vec::mls_decode::<Vec<u8>>(&mut rest)?;
    byte_vec::mls_decode::<Vec<u8>>(&mut rest)?;
    byte_vec::mls_decode(&mut rest)
}

/// A time as mls-rs counts it, from Unix milliseconds.
fn at(now: u64) -> MlsTime {
    MlsTime::from(now / 1_000)
}

/// The time from which on something is valid that is made now.
fn an_hour_before(now: u64) -> MlsTime {
    at(now.saturating_sub(HOUR_MILLISECONDS))
}
