//! What the relay checks before it stores anything of a conversation (sections 6.4, 6.5, 7.1 and
//! 8.2).
//!
//! Every check is a function of bytes. The relay keeps the [`GroupObject`] of the current epoch,
//! hands it over with each commit, and stores what the check returns. It keeps no state of
//! OpenMLS.
//!
//! The checks do not know the records of the relay. Who is certified, who has left and who accepts
//! whom is left to the caller: [`Change`] and [`NewConversation`] say about whom it has to ask. The
//! caller asks in the transaction in which it stores the result, and checks there too that the
//! epoch is still the current one.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use agenc_relay_crypto::CryptoError;
use agenc_relay_types::{AccountId, NetworkId};
use openmls::prelude::group_info::VerifiableGroupInfo;
use openmls::prelude::{OpenMlsCrypto as _, ProcessedMessageContent, PublicGroup};
use openmls::treesync::RatchetTree;
use openmls_libcrux_crypto::CryptoProvider;
use tls_codec::{Deserialize as _, Serialize, VLBytes};

use crate::encoding::EncodingError;
use crate::identity::{ConversationId, Device};
use crate::mls::{
    MlsError, at, conversation_id, read_application, read_commit, read_group, read_group_info,
    read_key_package, read_welcome, write,
};
use crate::nowhere::Nowhere;
use crate::policy::{ConversationPolicy, Kind, PolicyError};
use crate::rules::{Change, SUITE, Violation, authorize, check_group, device_of};
use crate::service::{Commit, Create, Failure, GroupObject, Send};

/// Checks what devices send. One value serves the whole relay.
pub struct Checker {
    network: NetworkId,
    crypto: CryptoProvider,
}

/// What the relay stores of a new conversation besides the request itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewConversation {
    /// The ID that the creator chose.
    pub conversation: ConversationId,
    /// What the conversation is.
    pub policy: ConversationPolicy,
    /// The accounts that the policy names besides that of the creator. As with a commit, each of
    /// them has to accept the account of the creator, or it took part in a conversation that this
    /// one replaces. Otherwise the answer is `forbidden`.
    pub newcomers: Vec<AccountId>,
}

/// What the relay stores of an accepted commit besides the request itself.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NewEpoch {
    /// The epoch that the commit creates.
    pub epoch: u64,
    /// The ratchet tree of that epoch.
    pub ratchet_tree: Vec<u8>,
    /// What changes, and what the caller still has to check.
    pub change: Change,
}

impl Checker {
    /// Makes the checks for the conversations of one network.
    pub fn new(network: NetworkId) -> Result<Self, CryptoError> {
        // libcrux refuses X25519 results of zero, as clients do. Not every library does.
        let crypto = CryptoProvider::new().map_err(|_| CryptoError::EntropyUnavailable)?;
        Ok(Self { network, crypto })
    }

    /// Checks a new conversation. `creator` is the device that sends the request.
    ///
    /// The caller checks that the creator is certified, that the
    /// [`newcomers`](NewConversation::newcomers) accept it, and what section 6.4 says about the
    /// principals of a direct conversation, about names and about replacing.
    pub fn create(&self, request: &Create, creator: &Device) -> Result<NewConversation, Refusal> {
        let (group, info) = read_group(&self.crypto, &request.group_info, &request.ratchet_tree)?;
        self.check_external_key(&info)?;
        let conversation = conversation_id(group.group_id())?;
        let (policy, devices) = check_group(&group, self.network)?;
        if group.group_context().epoch().as_u64() != 0 || devices.len() != 1 {
            return Err(invalid("a new group has one leaf and is at epoch 0"));
        }
        if !devices.values().eq([creator]) {
            return Err(Refusal::Sender);
        }
        if matches!(policy.kind, Kind::Channel(_)) && !policy.is_admin(&creator.principal) {
            return Err(invalid("the creator is not an admin of the channel"));
        }
        self.check_keys(&encryption_keys(&group.export_ratchet_tree())?)?;
        let newcomers = policy
            .principals()
            .into_iter()
            .map(|principal| principal.account)
            .filter(|account| *account != creator.principal.account)
            .collect();
        Ok(NewConversation {
            conversation,
            policy,
            newcomers,
        })
    }

    /// Checks a commit against the stored group. `sender` is the device that sends the request, and
    /// `now` the time in Unix milliseconds.
    pub fn commit(
        &self,
        stored: &GroupObject,
        request: &Commit,
        sender: &Device,
        now: u64,
    ) -> Result<NewEpoch, Refusal> {
        let commit = read_commit(&request.commit, request.conversation)?;
        let current = read_group_info(&stored.group_info).map_err(Refusal::Damaged)?;
        if commit.epoch() != current.epoch() {
            return Err(Refusal::Stale);
        }
        let (mut group, _) = read_group(&self.crypto, &stored.group_info, &stored.ratchet_tree)
            .map_err(Refusal::Damaged)?;

        let processed = group
            .process_message_with_lifetime_policy(&self.crypto, commit, at(now))
            .map_err(MlsError::new)?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.content() else {
            return Err(invalid("not a commit"));
        };
        let change = authorize(&group, &processed, staged)?;
        if change.committer != *sender {
            return Err(Refusal::Sender);
        }
        let packages: Vec<_> = staged
            .add_proposals()
            .map(|add| add.add_proposal().key_package().clone())
            .collect();
        let mut references = BTreeSet::new();
        for package in &packages {
            let reference = package.hash_ref(&self.crypto).map_err(MlsError::new)?;
            references.insert(reference.as_slice().to_vec());
        }
        check_welcome(&request.welcome, &references)?;

        let old_keys = encryption_keys(&group.export_ratchet_tree())?;
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            return Err(invalid("not a commit"));
        };
        group
            .merge_commit(&Nowhere, *staged)
            .map_err(MlsError::new)?;
        let tree = group.export_ratchet_tree();
        let ratchet_tree = write(&tree)?;
        self.check_next(
            &group,
            &request.group_info,
            &ratchet_tree,
            &change.committer,
        )?;
        let mut new_keys = encryption_keys(&tree)?;
        new_keys.retain(|key| !old_keys.contains(key));
        new_keys.extend(
            packages
                .iter()
                .map(|package| package.hpke_init_key().as_slice().to_vec()),
        );
        self.check_keys(&new_keys)?;

        Ok(NewEpoch {
            epoch: group.group_context().epoch().as_u64(),
            ratchet_tree,
            change,
        })
    }

    /// Checks a key package that `owner` publishes. `now` is the time in Unix milliseconds.
    /// Returns the Unix second in which the key package expires.
    pub fn key_package(&self, package: &[u8], owner: &Device, now: u64) -> Result<u64, Refusal> {
        let (package, device) = read_key_package(&self.crypto, package, self.network, now)?;
        if device != *owner {
            return Err(Refusal::Sender);
        }
        self.check_keys(&BTreeSet::from([
            package.hpke_init_key().as_slice().to_vec(),
            first_bytes(package.leaf_node().encryption_key())?,
        ]))?;
        Ok(package.life_time().not_after())
    }

    /// Reads the next epoch from the bytes that the relay will store and compares it with the
    /// epoch that the commit created.
    ///
    /// This finds more than processing the commit does. A commit is compared with the leaves of
    /// the tree, a whole tree also with its parent nodes. A commit that repeats the public key of
    /// a parent node would leave a group that nobody can join and that the relay cannot read.
    fn check_next(
        &self,
        group: &PublicGroup,
        group_info: &[u8],
        ratchet_tree: &[u8],
        committer: &Device,
    ) -> Result<(), Refusal> {
        let (next, info) = read_group(&self.crypto, group_info, ratchet_tree)?;
        let signer = next.leaf(info.signer()).map(device_of).transpose()?;
        if next.group_context() != group.group_context()
            || next.confirmation_tag() != group.confirmation_tag()
            || signer.as_ref() != Some(committer)
        {
            return Err(invalid("the group information does not match the commit"));
        }
        self.check_external_key(&info)
    }

    /// The group information carries the external key and no other extension.
    fn check_external_key(&self, info: &VerifiableGroupInfo) -> Result<(), Refusal> {
        let extensions = info.extensions();
        let external = extensions
            .external_pub()
            .filter(|_| extensions.iter().count() == 1)
            .ok_or_else(|| invalid("the group information needs the external key and no more"))?;
        self.check_keys(&BTreeSet::from([external
            .external_pub()
            .as_slice()
            .to_vec()]))
    }

    /// Encrypts to every key once. If a key in the tree were unusable, nobody could commit any
    /// more.
    fn check_keys(&self, keys: &BTreeSet<Vec<u8>>) -> Result<(), Refusal> {
        for key in keys {
            self.crypto
                .hpke_seal(SUITE.hpke_config(), key, b"", b"", b"")
                .map_err(|_| invalid("a public key is unusable"))?;
        }
        Ok(())
    }
}

/// Returns the epoch for which a commit was made, without checking the commit.
///
/// [`Checker::commit`] takes long in a large group. If this is not the current epoch, the relay
/// answers with `stale` at once.
pub fn commit_epoch(request: &Commit) -> Result<u64, Refusal> {
    let commit = read_commit(&request.commit, request.conversation)?;
    Ok(commit.epoch().as_u64())
}

/// Reads the outside of an encrypted message and returns its epoch. The relay accepts the message
/// only while this is the current epoch, and otherwise answers with `stale`.
///
/// The caller checks that the device that sends the message is in the group, that its account has
/// not left, and that it [may post](ConversationPolicy::may_post). The relay cannot see whose leaf
/// the message carries. The other members do.
pub fn message_epoch(request: &Send) -> Result<u64, Refusal> {
    let message = read_application(&request.message, request.conversation)?;
    Ok(message.epoch().as_u64())
}

/// The Welcome names every added key package once and no other. There is none if there are none.
fn check_welcome(welcome: &[u8], packages: &BTreeSet<Vec<u8>>) -> Result<(), Refusal> {
    let mut named = Vec::new();
    if !welcome.is_empty() {
        for secret in read_welcome(welcome)?.secrets() {
            named.push(secret.new_member().as_slice().to_vec());
        }
    }
    named.sort_unstable();
    if welcome.is_empty() != packages.is_empty() || !named.iter().eq(packages) {
        return Err(invalid("the Welcome does not match the added devices"));
    }
    Ok(())
}

/// The public keys of all nodes of a tree.
fn encryption_keys(tree: &RatchetTree) -> Result<BTreeSet<Vec<u8>>, MlsError> {
    let leaves = tree.leaves().map(|leaf| first_bytes(leaf.encryption_key()));
    leaves.chain(tree.parents().map(first_bytes)).collect()
}

/// The first `opaque<V>` of an encoding. A key is one, and a parent node starts with its key.
fn first_bytes(value: &impl Serialize) -> Result<Vec<u8>, MlsError> {
    let bytes = write(value)?;
    let first = VLBytes::tls_deserialize(&mut bytes.as_slice()).map_err(MlsError::new)?;
    Ok(first.into())
}

fn invalid(reason: &'static str) -> Refusal {
    Refusal::Invalid(MlsError::new(reason))
}

/// Why the relay refuses what a device sends.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The commit was made for another epoch.
    Stale,
    /// The commit, the group or the key package was made by another device than the one that sends
    /// it.
    Sender,
    /// The commit or the group breaks a rule of section 6.3.
    Rule(Violation),
    /// The request is malformed, breaks the rules of MLS or does not hold together.
    Invalid(MlsError),
    /// The stored group cannot be read. The conversation has to be replaced.
    Damaged(MlsError),
}

impl Refusal {
    /// The answer to the client. `epoch` and `head` are those of the conversation at this moment.
    /// For a key package, which has no conversation, they do not matter.
    #[must_use]
    pub fn answer(&self, epoch: u64, head: u64) -> Failure {
        match self {
            Self::Stale => Failure::Stale { epoch, head },
            Self::Sender => Failure::Forbidden,
            Self::Rule(
                Violation::TooManyDevices
                | Violation::Policy(PolicyError::Encoding(EncodingError::Limit)),
            ) => Failure::Limit,
            Self::Rule(violation) => Failure::invalid(violation),
            Self::Invalid(error) => Failure::invalid(error),
            Self::Damaged(_) => Failure::Frozen,
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stale => formatter.write_str("the commit was made for another epoch"),
            Self::Sender => formatter.write_str("another device made this"),
            Self::Rule(violation) => violation.fmt(formatter),
            Self::Invalid(error) => error.fmt(formatter),
            Self::Damaged(error) => write!(formatter, "the stored group is damaged: {error}"),
        }
    }
}

impl Error for Refusal {}

impl From<Violation> for Refusal {
    fn from(violation: Violation) -> Self {
        Self::Rule(violation)
    }
}

impl From<MlsError> for Refusal {
    fn from(error: MlsError) -> Self {
        Self::Invalid(error)
    }
}
