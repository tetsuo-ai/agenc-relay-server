//! The MLS steps of a device.
//!
//! Every step writes to the storage of the OpenMLS provider. The caller runs a step and the
//! storing of its result, such as the request to send or the new position in the log, in one
//! storage transaction. If a step fails, the caller rolls the transaction back and
//! [loads](Client::load) the group again.
//!
//! No transaction waits for the relay. A commit therefore has two halves: [`Client::commit`]
//! prepares it, and [`Client::read_commit`] applies it when it comes back in the log. If the relay
//! refuses it, [`Client::discard`] drops it.
//!
//! A join by external commit has one half: [`Client::join`] writes the state of the next epoch at
//! once, in the place of an older state of the group. That state was of no use any more, or the
//! device would not join. Until the relay has accepted the commit, the device neither reads nor
//! sends. If the relay refuses it, the device calls [`Client::forget`] and joins again with the
//! newer group. Its own commit is the first entry that it can read; it skips this entry.

use std::error::Error as StdError;
use std::fmt;

use agenc_relay_types::NetworkId;
use openmls::prelude::{
    BasicCredential, CredentialWithKey, KeyPackage, KeyPackageBundle, KeyPackageRef,
    LeafNodeLifetimePolicy, LeafNodeParameters, Lifetime, MlsGroup, MlsGroupJoinConfig,
    MlsMessageOut, OpenMlsProvider, PURE_PLAINTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent,
    Sender, SenderRatchetConfiguration, StagedWelcome, Welcome,
};
use openmls_traits::signatures::Signer;
use openmls_traits::storage::StorageProvider as _;
use zeroize::Zeroizing;

use crate::encoding::{Encoded as _, EncodingError};
use crate::identity::{ConversationId, Credential, Device, Roster};
use crate::limits::{KEY_PACKAGE_SECONDS, MAX_ADDED_DEVICES, MAX_LOST_MESSAGES, PADDING_BYTES};
use crate::message::Content;
use crate::mls::{
    MlsError, at, conversation_id, group_id, read_application, read_commit, read_group,
    read_group_info, read_key_package, read_tree, read_welcome, write,
};
use crate::policy::{ConversationPolicy, PolicyError};
use crate::rules::{
    Change, SUITE, Violation, authorize, capabilities, check_group, device_of, devices_of,
    group_extensions, judge, policy_of,
};
use crate::service::{Claimed, Commit, Create, GroupObject, Send, WelcomeObject};

/// How long before now the lifetime of a new key package starts, in seconds.
const LIFETIME_START_SECONDS: u64 = 3_600;

/// A device: its keys, and where it keeps the state of its groups.
pub struct Client<'a, P, S> {
    /// Cryptography, randomness and storage.
    pub provider: &'a P,
    /// Signs with the leaf key.
    pub signer: &'a S,
    /// The public leaf key.
    pub leaf_key: &'a [u8],
    /// Proves that the device belongs to its account. One that the device has just made is as good
    /// as an older one.
    pub credential: &'a Credential,
    /// The network of the relay.
    pub network: NetworkId,
}

/// A new key package. Its private keys are in the storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewKeyPackage {
    /// Names the key package in the storage.
    pub reference: KeyPackageRef,
    /// What the device publishes.
    pub package: Vec<u8>,
}

/// A key package of a certified device, ready to be added to a group.
#[derive(Clone, Debug)]
pub struct CheckedPackage {
    package: KeyPackage,
    device: Device,
}

impl CheckedPackage {
    /// The device that the key package adds.
    #[must_use]
    pub const fn device(&self) -> &Device {
        &self.device
    }
}

/// What a commit should do. An empty edit replaces the keys of the device (section 10.7).
#[derive(Clone, Debug, Default)]
pub struct Edit {
    /// The new policy. Devices that it does not admit are removed.
    pub policy: Option<ConversationPolicy>,
    /// Adds up to 16 devices.
    pub add: Vec<CheckedPackage>,
    /// Removes these devices as far as they are in the group.
    pub remove: Vec<Device>,
}

/// A group as a device sees it from the outside.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Preview {
    /// What the conversation is and whom it admits.
    pub policy: ConversationPolicy,
    /// The devices in the group.
    pub devices: Vec<Device>,
}

/// A group that a device entered with a Welcome.
#[derive(Debug)]
pub struct Entered {
    /// The group.
    pub group: MlsGroup,
    /// Whether the Welcome was made for a last-resort key package. If so, the device soon replaces
    /// that package and its keys in the group (sections 7.1 and 10.7).
    pub with_last_resort: bool,
    /// The device that added this one.
    pub added_by: Device,
}

/// What a commit of the log did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Applied {
    /// The group is in its next epoch.
    Changed(Change),
    /// This device is no longer in the group.
    Removed(Change),
}

/// What a message of the log is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Message {
    /// A message of another device.
    From {
        /// The device.
        device: Device,
        /// What it says, or `None` if this program cannot display it.
        content: Option<Content>,
    },
    /// The policy does not let the sender post. The client ignores the message.
    NotPermitted {
        /// The device that sent it.
        device: Device,
    },
    /// The message carries the leaf of this device. It is one of its own if the device knows its
    /// [hash](crate::message::message_hash). Otherwise the database of the device is an old copy,
    /// or another member forged the message.
    Own,
}

impl<P: OpenMlsProvider, S: Signer> Client<'_, P, S> {
    /// This device as other members see it.
    #[must_use]
    pub fn device(&self) -> Device {
        self.credential.device(self.leaf_key)
    }

    /// Makes a key package and keeps its private keys in the storage. It is valid for 84 days.
    ///
    /// `now` is the server's time in Unix milliseconds. The lifetime starts one hour earlier, in
    /// case the client's idea of the server's time is not exact.
    pub fn key_package(&self, now: u64) -> Result<NewKeyPackage, Error> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .key_package_lifetime(lifetime(now))
            .build(SUITE, self.provider, self.signer, self.mls_credential()?)
            .map_err(mls)?;
        let package = bundle.into_key_package();
        Ok(NewKeyPackage {
            reference: package.hash_ref(self.provider.crypto()).map_err(mls)?,
            package: write(&MlsMessageOut::from(package))?,
        })
    }

    /// Deletes the private keys of a key package that nobody can use any more.
    pub fn drop_key_package(&self, reference: &KeyPackageRef) -> Result<(), Error> {
        self.provider
            .storage()
            .delete_key_package(reference)
            .map_err(mls)
    }

    /// Checks a claimed key package before the device is added: signature, form, credential and
    /// lifetime, and that the newest roster of its account lists the device. `now` is the server's
    /// time in Unix milliseconds.
    pub fn check_package(
        &self,
        claimed: &Claimed,
        roster: &Roster,
        now: u64,
    ) -> Result<CheckedPackage, Error> {
        let crypto = self.provider.crypto();
        let (package, device) = read_key_package(crypto, &claimed.package.0, self.network, now)?;
        if device.id() != claimed.device || !roster.certifies(&device) {
            return Err(MlsError::new("the key package is not of a certified device").into());
        }
        Ok(CheckedPackage { package, device })
    }

    /// Creates a group with this device as its only leaf. `now` is the server's time in Unix
    /// milliseconds.
    pub fn create(
        &self,
        conversation: ConversationId,
        policy: &ConversationPolicy,
        now: u64,
    ) -> Result<(MlsGroup, Create), Error> {
        let group = MlsGroup::builder()
            .with_group_id(group_id(conversation))
            .ciphersuite(SUITE)
            .with_capabilities(capabilities())
            .with_group_context_extensions(group_extensions(policy)?)
            .with_wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .max_past_epochs(0)
            .number_of_resumption_psks(0)
            .use_ratchet_tree_extension(false)
            .padding_size(PADDING_BYTES)
            .sender_ratchet_configuration(sender_ratchet())
            .lifetime(lifetime(now))
            .build(self.provider, self.signer, self.mls_credential()?)
            .map_err(mls)?;
        self.check(&group)?;
        let info = group
            .export_group_info(self.provider.crypto(), self.signer, false)
            .map_err(mls)?;
        let create = Create {
            group_info: write(&info)?,
            ratchet_tree: write(&group.export_ratchet_tree())?,
        };
        Ok((group, create))
    }

    /// Loads a group from the storage.
    pub fn load(&self, conversation: ConversationId) -> Result<Option<MlsGroup>, Error> {
        MlsGroup::load(self.provider.storage(), &group_id(conversation)).map_err(mls)
    }

    /// Prepares a commit. The group stays in its epoch until [`read_commit`](Self::read_commit)
    /// gets the commit back from the log.
    ///
    /// `after` is the number of the last entry that the device has read, and `now` the server's
    /// time in Unix milliseconds. A commit that breaks a rule of section 6.3 is not made, and
    /// neither is a second one while the outcome of the first is open.
    pub fn commit(
        &self,
        group: &mut MlsGroup,
        edit: Edit,
        after: u64,
        now: u64,
    ) -> Result<Commit, Error> {
        if edit.add.len() > MAX_ADDED_DEVICES {
            return Err(EncodingError::Limit.into());
        }
        // OpenMLS would put a second commit in the place of the first one. If the relay has
        // accepted the first, this device could not read it any more.
        if group.pending_commit().is_some() {
            return Err(MlsError::new("the last commit is still open").into());
        }
        // OpenMLS does not notice this if another device has taken the place in the tree.
        if !group.is_active() {
            return Err(MlsError::new("the device is not in the group").into());
        }
        let not_admitted = |device: &Device| {
            let policy = edit.policy.as_ref();
            policy.is_some_and(|policy| !policy.admits(&device.principal))
        };
        let remove: Vec<_> = devices_of(group.public_group())?
            .into_iter()
            .filter(|(_, device)| edit.remove.contains(device) || not_admitted(device))
            .map(|(index, _)| index)
            .collect();
        let mut builder = group
            .commit_builder()
            .leaf_node_lifetime_policy(at(now))
            .propose_removals(remove)
            .propose_adds(edit.add.into_iter().map(|checked| checked.package));
        if let Some(policy) = &edit.policy {
            builder = builder
                .propose_group_context_extensions(group_extensions(policy)?)
                .map_err(mls)?;
        }
        let bundle = builder
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(false)
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                self.signer,
                |_| true,
            )
            .map_err(mls)?
            .stage_commit(self.provider)
            .map_err(mls)?;
        if let Err(violation) = judge_pending(group) {
            self.discard(group)?;
            return Err(violation);
        }
        request(group, after, bundle.into_messages())
    }

    /// Drops a commit that the relay refused.
    pub fn discard(&self, group: &mut MlsGroup) -> Result<(), Error> {
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(mls)
    }

    /// Reads a group without joining it: to show the user what an invitation is about, or what a
    /// conversation was that names an older root key of the account (section 6.6).
    pub fn preview(
        &self,
        conversation: ConversationId,
        object: &GroupObject,
    ) -> Result<Preview, Error> {
        let (group, _) = read_group(
            self.provider.crypto(),
            &object.group_info,
            &object.ratchet_tree,
        )?;
        if *group.group_id() != group_id(conversation) {
            return Err(Error::WrongGroup);
        }
        let (policy, devices) = check_group(&group, self.network)?;
        Ok(Preview {
            policy,
            devices: devices.into_values().collect(),
        })
    }

    /// Joins by external commit. An older leaf of this device is removed, and a state of the group
    /// that the storage still has is replaced.
    ///
    /// `known` is the highest epoch of the conversation that the device has seen, or 0. A group
    /// that would not get past it is refused (section 6.6).
    pub fn join(
        &self,
        conversation: ConversationId,
        object: &GroupObject,
        known: u64,
    ) -> Result<(MlsGroup, Commit), Error> {
        let leaf = LeafNodeParameters::builder()
            .with_capabilities(capabilities())
            .build();
        let (group, bundle) = MlsGroup::external_commit_builder()
            .with_ratchet_tree(read_tree(&object.ratchet_tree)?)
            .with_config(config())
            .skip_lifetime_validation()
            .build_group(
                self.provider,
                read_group_info(&object.group_info)?,
                self.mls_credential()?,
            )
            .map_err(mls)?
            .leaf_node_parameters(leaf)
            .load_psks(self.provider.storage())
            .map_err(mls)?
            .create_group_info(true)
            .use_ratchet_tree_extension(false)
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                self.signer,
                |_| true,
            )
            .map_err(mls)?
            .finalize(self.provider)
            .map_err(mls)?;
        self.check_joined(&group, conversation, known)?;
        let commit = request(&group, object.sequence, bundle.into_messages())?;
        Ok((group, commit))
    }

    /// Joins with a Welcome. `known` is the same as for [`join`](Self::join).
    ///
    /// The private keys of the key package are deleted, unless it is one of `last_resort`: other
    /// Welcomes may have been made for it.
    pub fn enter(
        &self,
        conversation: ConversationId,
        object: &WelcomeObject,
        last_resort: &[KeyPackageRef],
        known: u64,
    ) -> Result<Entered, Error> {
        let welcome = read_welcome(&object.welcome)?;
        let kept = self.last_resort_keys(&welcome, last_resort)?;
        let staged = StagedWelcome::build_from_welcome(self.provider, &config(), welcome)
            .map_err(mls)?
            .with_ratchet_tree(read_tree(&object.ratchet_tree)?)
            .skip_lifetime_validation()
            .replace_old_group()
            .build()
            .map_err(mls)?;
        let added_by = device_of(staged.welcome_sender().map_err(mls)?)?;
        let group = staged.into_group(self.provider).map_err(mls)?;
        self.check_joined(&group, conversation, known)?;
        if let Some((reference, keys)) = &kept {
            self.provider
                .storage()
                .write_key_package(reference, keys)
                .map_err(mls)?;
        }
        Ok(Entered {
            group,
            with_last_resort: kept.is_some(),
            added_by,
        })
    }

    /// The private keys that a Welcome is going to use, if they are those of a last-resort key
    /// package. OpenMLS takes the first key package that the storage has, and deletes it.
    fn last_resort_keys(
        &self,
        welcome: &Welcome,
        last_resort: &[KeyPackageRef],
    ) -> Result<Option<(KeyPackageRef, KeyPackageBundle)>, Error> {
        for secret in welcome.secrets() {
            let reference = secret.new_member();
            let keys = self
                .provider
                .storage()
                .key_package::<_, KeyPackageBundle>(&reference)
                .map_err(mls)?;
            if let Some(keys) = keys {
                let is_last_resort = last_resort.contains(&reference);
                return Ok(is_last_resort.then_some((reference, keys)));
            }
        }
        Ok(None)
    }

    /// Deletes everything that the storage has of the group: when the relay refused a join, when
    /// this device was removed, or when the conversation was closed or replaced.
    pub fn forget(&self, group: &mut MlsGroup) -> Result<(), Error> {
        group.delete(self.provider.storage()).map_err(mls)
    }

    /// Encrypts a message.
    pub fn send(&self, group: &mut MlsGroup, content: &Content) -> Result<Send, Error> {
        let content = Zeroizing::new(content.encode()?);
        let message = group
            .create_message(self.provider, self.signer, &content)
            .map_err(mls)?;
        Ok(Send {
            conversation: conversation_id(group.group_id())?,
            message: write(&message)?,
        })
    }

    /// Applies the next commit of the log: that of another device, or the one that this device
    /// prepared.
    ///
    /// With [`Error::Rule`] the conversation is broken. After any other error the device gives up
    /// its state and joins again (section 10.1); [`author`](Self::author) says whose commit it was.
    pub fn read_commit(&self, group: &mut MlsGroup, commit: &[u8]) -> Result<Applied, Error> {
        let commit = read_commit(commit, conversation_id(group.group_id())?)?;
        let processed = group
            .process_message_with_lifetime_policy(
                self.provider,
                commit,
                LeafNodeLifetimePolicy::Skip,
            )
            .map_err(mls)?;
        let change = match processed.content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                authorize(group.public_group(), &processed, staged)?
            }
            ProcessedMessageContent::OwnPendingCommit => judge_pending(group)?,
            _ => return Err(MlsError::new("not a commit").into()),
        };
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            group.merge_pending_commit(self.provider).map_err(mls)?;
            return Ok(Applied::Changed(change));
        };
        let removed = staged.self_removed();
        group
            .merge_staged_commit(self.provider, *staged)
            .map_err(mls)?;
        Ok(if removed {
            Applied::Removed(change)
        } else {
            Applied::Changed(change)
        })
    }

    /// The device that made a commit which [`read_commit`](Self::read_commit) could not process.
    /// `group` is still in the epoch before it.
    ///
    /// This checks the commit from the outside, like the relay, so the device has signed it. It is
    /// not always the one that caused the damage (section 6.5). `None` means that nobody can be
    /// named: the state of this device is unusable, or the relay should have refused the commit.
    #[must_use]
    pub fn author(&self, group: &MlsGroup, commit: &[u8]) -> Option<Device> {
        let group = group.public_group();
        let commit = read_commit(commit, conversation_id(group.group_id()).ok()?).ok()?;
        let processed = group
            .process_message_with_lifetime_policy(
                self.provider.crypto(),
                commit,
                LeafNodeLifetimePolicy::Skip,
            )
            .ok()?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.content() else {
            return None;
        };
        let change = authorize(group, &processed, staged).ok()?;
        Some(change.committer)
    }

    /// Decrypts the next message of the log. A message that causes an error is reported and
    /// skipped; the epoch goes on.
    pub fn read_message(&self, group: &mut MlsGroup, message: &[u8]) -> Result<Message, Error> {
        let message = read_application(message, conversation_id(group.group_id())?)?;
        let processed = group.process_message(self.provider, message).map_err(mls)?;
        let sender = processed.sender().clone();
        let content = match processed.into_content() {
            ProcessedMessageContent::OwnPrivateMessage => return Ok(Message::Own),
            ProcessedMessageContent::ApplicationMessage(message) => {
                Zeroizing::new(message.into_bytes())
            }
            _ => return Err(MlsError::new("not a message").into()),
        };
        let Sender::Member(index) = sender else {
            return Err(MlsError::new("the sender is not a member").into());
        };
        let leaf = group.public_group().leaf(index).ok_or(Violation::Sender)?;
        let device = device_of(leaf)?;
        let policy = policy_of(group.public_group().group_context())?;
        Ok(if policy.may_post(&device.principal) {
            Message::From {
                device,
                content: Content::decode(&content).ok(),
            }
        } else {
            Message::NotPermitted { device }
        })
    }

    /// What a device checks before it uses a group that it joined (section 6.6).
    fn check_joined(
        &self,
        group: &MlsGroup,
        conversation: ConversationId,
        known: u64,
    ) -> Result<(), Error> {
        if *group.group_id() != group_id(conversation) || group.epoch().as_u64() <= known {
            return Err(Error::WrongGroup);
        }
        self.check(group)
    }

    fn check(&self, group: &MlsGroup) -> Result<(), Error> {
        check_group(group.public_group(), self.network)?;
        Ok(())
    }

    fn mls_credential(&self) -> Result<CredentialWithKey, Error> {
        Ok(CredentialWithKey {
            credential: BasicCredential::new(self.credential.encode()?).into(),
            signature_key: self.leaf_key.into(),
        })
    }
}

/// Judges the commit that this device has prepared.
fn judge_pending(group: &MlsGroup) -> Result<Change, Error> {
    let commit = group
        .pending_commit()
        .ok_or_else(|| MlsError::new("no commit is prepared"))?;
    let sender = Sender::Member(group.own_leaf_index());
    Ok(judge(group.public_group(), &sender, commit)?)
}

/// The lifetime of a key package, and of the first leaf of a group.
fn lifetime(now: u64) -> Lifetime {
    let start = (now / 1_000).saturating_sub(LIFETIME_START_SECONDS);
    Lifetime::init(start, start.saturating_add(KEY_PACKAGE_SECONDS))
}

fn config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .max_past_epochs(0)
        .number_of_resumption_psks(0)
        .use_ratchet_tree_extension(false)
        .padding_size(PADDING_BYTES)
        .sender_ratchet_configuration(sender_ratchet())
        .build()
}

fn sender_ratchet() -> SenderRatchetConfiguration {
    let tolerance = SenderRatchetConfiguration::default().out_of_order_tolerance();
    SenderRatchetConfiguration::new(tolerance, MAX_LOST_MESSAGES)
}

/// The request for a commit that OpenMLS made.
fn request(
    group: &MlsGroup,
    after: u64,
    (commit, welcome, info): (MlsMessageOut, Option<MlsMessageOut>, Option<MlsMessageOut>),
) -> Result<Commit, Error> {
    let info = info.ok_or_else(|| MlsError::new("no group information"))?;
    Ok(Commit {
        conversation: conversation_id(group.group_id())?,
        after,
        commit: write(&commit)?,
        group_info: write(&info)?,
        welcome: welcome.as_ref().map(write).transpose()?.unwrap_or_default(),
    })
}

fn mls(error: impl fmt::Display) -> Error {
    Error::Mls(MlsError::new(error))
}

/// Why a step failed.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// A commit or a group breaks a rule of section 6.3. The relay should not have let it in.
    Rule(Violation),
    /// The relay handed out another group, or a state of it that the device has already passed.
    WrongGroup,
    /// The content of a message is too long, or a commit adds too many devices.
    Encoding(EncodingError),
    /// The input cannot be processed, or the step is not possible now.
    Mls(MlsError),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(violation) => violation.fmt(formatter),
            Self::WrongGroup => formatter.write_str("another group or an old state of it"),
            Self::Encoding(error) => error.fmt(formatter),
            Self::Mls(error) => error.fmt(formatter),
        }
    }
}

impl StdError for Error {}

impl From<Violation> for Error {
    fn from(violation: Violation) -> Self {
        Self::Rule(violation)
    }
}

impl From<PolicyError> for Error {
    fn from(error: PolicyError) -> Self {
        Self::Rule(error.into())
    }
}

impl From<EncodingError> for Error {
    fn from(error: EncodingError) -> Self {
        Self::Encoding(error)
    }
}

impl From<MlsError> for Error {
    fn from(error: MlsError) -> Self {
        Self::Mls(error)
    }
}
