//! Reading and writing MLS objects, for the relay and for clients.
//!
//! All objects are `MLSMessage`s, except the ratchet tree.

use std::error::Error;
use std::fmt;

use agenc_relay_types::NetworkId;
use openmls::prelude::group_info::VerifiableGroupInfo;
use openmls::prelude::{
    ContentType, GroupId, KeyPackage, LeafNodeLifetimePolicy, MlsMessageBodyIn, MlsMessageIn,
    OpenMlsCrypto, PrivateMessageIn, ProposalStore, ProtocolVersion, PublicGroup, PublicMessageIn,
    RatchetTreeIn, Welcome,
};
use tls_codec::{Deserialize as _, Serialize, VLBytes};

use crate::identity::{ConversationId, Device};
use crate::limits::{KEY_PACKAGE_SECONDS, PADDING_BYTES};
use crate::nowhere::Nowhere;
use crate::rules::{SUITE, new_device_of};

/// An MLS object is malformed, OpenMLS refuses it, or it is not what it should be. The text says
/// why and is meant for logs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MlsError(String);

impl MlsError {
    pub(crate) fn new(reason: impl fmt::Display) -> Self {
        Self(reason.to_string())
    }
}

impl fmt::Display for MlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for MlsError {}

pub(crate) fn group_id(conversation: ConversationId) -> GroupId {
    GroupId::from_slice(conversation.as_bytes())
}

pub(crate) fn conversation_id(group: &GroupId) -> Result<ConversationId, MlsError> {
    group
        .as_slice()
        .try_into()
        .map(ConversationId::from_bytes)
        .map_err(|_| MlsError::new("the group ID is not a conversation ID"))
}

pub(crate) fn write(value: &impl Serialize) -> Result<Vec<u8>, MlsError> {
    value.tls_serialize_detached().map_err(MlsError::new)
}

fn read(bytes: &[u8]) -> Result<MlsMessageBodyIn, MlsError> {
    MlsMessageIn::tls_deserialize_exact(bytes)
        .map(MlsMessageIn::extract)
        .map_err(MlsError::new)
}

pub(crate) fn read_tree(bytes: &[u8]) -> Result<RatchetTreeIn, MlsError> {
    RatchetTreeIn::tls_deserialize_exact(bytes).map_err(MlsError::new)
}

pub(crate) fn read_group_info(bytes: &[u8]) -> Result<VerifiableGroupInfo, MlsError> {
    match read(bytes)? {
        MlsMessageBodyIn::GroupInfo(info) if info.ciphersuite() == SUITE => Ok(info),
        _ => Err(MlsError::new("not a group information of this suite")),
    }
}

/// Reads a group from the outside, with all checks of a device that joins it. Lifetimes are not
/// checked: they mattered when the leaves were added.
pub(crate) fn read_group(
    crypto: &impl OpenMlsCrypto,
    group_info: &[u8],
    ratchet_tree: &[u8],
) -> Result<(PublicGroup, VerifiableGroupInfo), MlsError> {
    let info = read_group_info(group_info)?;
    let (group, _) = PublicGroup::from_external_with_lifetime_policy(
        crypto,
        &Nowhere,
        read_tree(ratchet_tree)?,
        info.clone(),
        ProposalStore::new(),
        LeafNodeLifetimePolicy::Skip,
    )
    .map_err(MlsError::new)?;
    Ok((group, info))
}

pub(crate) fn read_welcome(bytes: &[u8]) -> Result<Welcome, MlsError> {
    match read(bytes)? {
        MlsMessageBodyIn::Welcome(welcome) if welcome.ciphersuite() == SUITE => Ok(welcome),
        _ => Err(MlsError::new("not a Welcome of this suite")),
    }
}

pub(crate) fn read_commit(
    bytes: &[u8],
    conversation: ConversationId,
) -> Result<PublicMessageIn, MlsError> {
    match read(bytes)? {
        MlsMessageBodyIn::PublicMessage(message)
            if message.content_type() == ContentType::Commit
                && *message.group_id() == group_id(conversation) =>
        {
            Ok(message)
        }
        _ => Err(MlsError::new("not a commit of this conversation")),
    }
}

/// Reads an encrypted message of a conversation, without decrypting it, and checks that it has the
/// form of section 6.1.
pub(crate) fn read_application(
    bytes: &[u8],
    conversation: ConversationId,
) -> Result<PrivateMessageIn, MlsError> {
    let message = match read(bytes)? {
        MlsMessageBodyIn::PrivateMessage(message)
            if message.content_type() == ContentType::Application
                && *message.group_id() == group_id(conversation)
                && message.aad().is_empty() =>
        {
            message
        }
        _ => return Err(MlsError::new("not a message of this conversation")),
    };
    let length = ciphertext_length(bytes)?;
    if length == 0 || !length.is_multiple_of(PADDING_BYTES) {
        return Err(MlsError::new("the message is not padded"));
    }
    Ok(message)
}

/// How long the ciphertext of a message is. OpenMLS reads the ciphertext but does not show it.
fn ciphertext_length(message: &[u8]) -> Result<usize, MlsError> {
    // The version, the wire format and the group ID, then the epoch, the content type and the
    // additional data, then the encrypted sender and the ciphertext.
    type Fields = ((u16, u16, VLBytes), (u64, u8, VLBytes), (VLBytes, VLBytes));
    let (_, _, (_, ciphertext)) = Fields::tls_deserialize_exact(message).map_err(MlsError::new)?;
    Ok(ciphertext.as_slice().len())
}

/// Reads a key package and checks its signature, its form, its credential and its lifetime. `now`
/// is the server's time in Unix milliseconds. Returns the device that made it too.
pub(crate) fn read_key_package(
    crypto: &impl OpenMlsCrypto,
    bytes: &[u8],
    network: NetworkId,
    now: u64,
) -> Result<(KeyPackage, Device), MlsError> {
    let MlsMessageBodyIn::KeyPackage(package) = read(bytes)? else {
        return Err(MlsError::new("not a key package"));
    };
    let package = package
        .validate_with_lifetime_policy(crypto, ProtocolVersion::Mls10, at(now))
        .map_err(MlsError::new)?;
    let lifetime = package.life_time();
    let valid_for = lifetime.not_after().checked_sub(lifetime.not_before());
    if package.ciphersuite() != SUITE
        || package.extensions().iter().next().is_some()
        || valid_for.is_none_or(|seconds| seconds > KEY_PACKAGE_SECONDS)
    {
        return Err(MlsError::new(
            "the key package is not in the permitted form",
        ));
    }
    let device = new_device_of(package.leaf_node(), network).map_err(MlsError::new)?;
    Ok((package, device))
}

/// Lifetimes are checked at the server's time, which is given in Unix milliseconds.
pub(crate) fn at(now: u64) -> LeafNodeLifetimePolicy {
    LeafNodeLifetimePolicy::VerifyAt(now / 1_000)
}
