//! The form of a group (section 6.1) and whether a commit is allowed (section 6.3).
//!
//! [`authorize`] judges a commit that OpenMLS has verified and staged but not merged. The relay
//! runs it on its copy of the public group and a client on
//! [`MlsGroup::public_group`](openmls::group::MlsGroup::public_group), so both come to the same
//! answer.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use agenc_relay_types::{AccountId, NetworkId};
use openmls::prelude::{
    BasicCredential, Capabilities, Ciphersuite, CredentialType, Extension, ExtensionType,
    Extensions, GroupContext, LeafNode, LeafNodeIndex, ProcessedMessage, Proposal,
    ProposalOrRefType, ProposalType, PublicGroup, RequiredCapabilitiesExtension, Sender,
    StagedCommit, UnknownExtension,
};

use crate::encoding::{Encoded as _, EncodingError};
use crate::identity::{Credential, Device};
use crate::limits::MAX_CONVERSATION_DEVICES;
use crate::policy::{ConversationPolicy, PolicyError};

/// The cipher suite of every group: ML-KEM-768 with X25519, ChaCha20-Poly1305, SHA-384 and
/// ML-DSA-44 (0x0020).
pub const SUITE: Ciphersuite = Ciphersuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44;

/// The type of the group context extension that carries the conversation policy.
pub const POLICY_EXTENSION: u16 = 0xF1C1;

/// The capabilities that every leaf states, and no others.
#[must_use]
pub fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[ExtensionType::Unknown(POLICY_EXTENSION)]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

/// What the group demands of every leaf.
fn required_capabilities() -> RequiredCapabilitiesExtension {
    RequiredCapabilitiesExtension::new(
        &[ExtensionType::Unknown(POLICY_EXTENSION)],
        &[],
        &[CredentialType::Basic],
    )
}

/// The two extensions of the group context.
pub(crate) fn group_extensions(
    policy: &ConversationPolicy,
) -> Result<Extensions<GroupContext>, PolicyError> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(required_capabilities()),
        Extension::Unknown(POLICY_EXTENSION, UnknownExtension(policy.encode()?)),
    ])
    .map_err(|_| EncodingError::Malformed.into())
}

/// The policy in a group context, which has the two extensions of section 6.1 and no others.
pub fn policy_of(context: &GroupContext) -> Result<ConversationPolicy, Violation> {
    let extensions = context.extensions();
    if extensions.iter().count() != 2
        || extensions.required_capabilities() != Some(&required_capabilities())
    {
        return Err(Violation::Context);
    }
    let policy = extensions
        .unknown(POLICY_EXTENSION)
        .ok_or(Violation::Context)?;
    Ok(ConversationPolicy::decode(&policy.0)?)
}

/// The credential of a leaf, which has exactly the form of section 6.1.
fn credential_of(leaf: &LeafNode) -> Result<Credential, Violation> {
    if *leaf.capabilities() != capabilities() || leaf.extensions().iter().next().is_some() {
        return Err(Violation::Leaf);
    }
    let credential =
        BasicCredential::try_from(leaf.credential().clone()).map_err(|_| Violation::Leaf)?;
    Credential::decode(credential.identity()).map_err(|_| Violation::Leaf)
}

/// The device of a leaf whose credential was checked when it came into the group.
pub(crate) fn device_of(leaf: &LeafNode) -> Result<Device, Violation> {
    Ok(credential_of(leaf)?.device(leaf.signature_key().as_slice()))
}

/// The device of a leaf that is new.
pub(crate) fn new_device_of(leaf: &LeafNode, network: NetworkId) -> Result<Device, Violation> {
    credential_of(leaf)?
        .verify(network, leaf.signature_key().as_slice())
        .map_err(|_| Violation::Credential)
}

/// The devices of a group by leaf index. The group was checked when it was first used.
pub fn devices_of(group: &PublicGroup) -> Result<BTreeMap<LeafNodeIndex, Device>, Violation> {
    read_leaves(group, device_of)
}

fn read_leaves(
    group: &PublicGroup,
    read: impl Fn(&LeafNode) -> Result<Device, Violation>,
) -> Result<BTreeMap<LeafNodeIndex, Device>, Violation> {
    group
        .treesync()
        .full_leaves()
        .map(|(index, leaf)| Ok((index, read(leaf)?)))
        .collect()
}

/// Checks a group before it is used: its form, that it belongs to this network, the credential of
/// every leaf, and that the policy admits it.
pub(crate) fn check_group(
    group: &PublicGroup,
    network: NetworkId,
) -> Result<(ConversationPolicy, BTreeMap<LeafNodeIndex, Device>), Violation> {
    let policy = policy_of(group.group_context())?;
    if policy.network != network {
        return Err(Violation::Network);
    }
    let devices = read_leaves(group, |leaf| new_device_of(leaf, network))?;
    check_members(&policy, devices.values())?;
    Ok((policy, devices))
}

fn check_members<'a>(
    policy: &ConversationPolicy,
    devices: impl Iterator<Item = &'a Device> + Clone,
) -> Result<(), Violation> {
    if devices.clone().count() > MAX_CONVERSATION_DEVICES {
        return Err(Violation::TooManyDevices);
    }
    let mut devices = devices;
    if !devices.all(|device| policy.admits(&device.principal)) {
        return Err(Violation::NotAdmitted);
    }
    Ok(())
}

/// What an authorized commit does.
///
/// The rules that depend on rosters, on who has left and on what people allow are for the relay to
/// check, because only the relay knows these things when a commit arrives. This has to hold, or the
/// relay gives the answer that stands behind it:
///
/// - the committer is certified if it `joined`, and otherwise its account has not left (`forbidden`);
/// - every device in `added` is certified (`stale`);
/// - every device in `expelled` is not certified, or its account has left (`invalid`);
/// - every account in `newcomers` accepts the account of the committer, or took part in a
///   conversation that this one replaced and has not left since then (`forbidden`); and
/// - if the account of a device in `added` has left, it accepts the account of the committer
///   (`forbidden`).
///
/// The committer that has joined, the accounts in `newcomers` and those of the devices in `added`
/// have not left any more.
///
/// A client does not check them. It shows who made the change.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    /// The device that made the commit.
    pub committer: Device,
    /// Whether the committer added itself with this commit, an external commit.
    pub joined: bool,
    /// The devices that the committer added.
    pub added: Vec<Device>,
    /// The devices that the committer removed. If the committer joined, this is its own older leaf.
    pub removed: Vec<Device>,
    /// Those of the removed devices that nothing in the group gives a reason to remove: the policy
    /// admits them, and they are of another principal than the committer.
    pub expelled: Vec<Device>,
    /// The accounts that the commit names in the policy for the first time, or to which it gives
    /// their first device in the group. The account of the committer is never one of them.
    pub newcomers: Vec<AccountId>,
    /// The policy of the new epoch.
    pub policy: ConversationPolicy,
}

/// Decides whether `commit` may turn the current epoch of `group` into the next one. `message` is
/// the message that carried the commit.
pub fn authorize(
    group: &PublicGroup,
    message: &ProcessedMessage,
    commit: &StagedCommit,
) -> Result<Change, Violation> {
    if !message.aad().is_empty() {
        return Err(Violation::AuthenticatedData);
    }
    judge(group, message.sender(), commit)
}

/// [`authorize`] for a commit that has not been sent yet.
pub(crate) fn judge(
    group: &PublicGroup,
    sender: &Sender,
    commit: &StagedCommit,
) -> Result<Change, Violation> {
    let old = policy_of(group.group_context())?;
    let new = policy_of(commit.group_context())?;
    let before = devices_of(group)?;

    let path_leaf = commit.update_path_leaf_node();
    let (committer, joined) = match sender {
        Sender::Member(index) => {
            let leaf = group.leaf(*index).ok_or(Violation::Sender)?;
            if let Some(new) = path_leaf
                && (credential_of(new)? != credential_of(leaf)?
                    || new.signature_key() != leaf.signature_key())
            {
                return Err(Violation::Committer);
            }
            (device_of(leaf)?, false)
        }
        Sender::NewMemberCommit => {
            let leaf = path_leaf.ok_or(Violation::Sender)?;
            (new_device_of(leaf, old.network)?, true)
        }
        _ => return Err(Violation::Sender),
    };

    if new != old && !(old.is_admin(&committer.principal) && old.may_become(&new)) {
        return Err(Violation::PolicyChange);
    }

    let mut staying = before.clone();
    let mut added = Vec::new();
    let mut removed = Vec::new();
    for queued in commit.queued_proposals() {
        if queued.proposal_or_ref_type() == ProposalOrRefType::Reference {
            return Err(Violation::Reference);
        }
        match queued.proposal() {
            Proposal::Add(add) if !joined => {
                let package = add.key_package();
                if package.extensions().iter().next().is_some() {
                    return Err(Violation::Leaf);
                }
                added.push(new_device_of(package.leaf_node(), old.network)?);
            }
            Proposal::Remove(remove) => {
                let device = staying.remove(&remove.removed());
                removed.push(device.ok_or(Violation::RemovedTwice)?);
            }
            // The new policy is judged above.
            Proposal::GroupContextExtensions(_) if !joined => {}
            Proposal::ExternalInit(_) if joined => {}
            other => return Err(Violation::Proposal(other.proposal_type())),
        }
    }

    let own_leaf = |device: &Device| device.leaf_hash == committer.leaf_hash;
    if joined && !removed.iter().all(own_leaf) {
        return Err(Violation::ForeignLeaf);
    }
    let itself = joined.then_some(&committer);
    check_members(&new, staying.values().chain(&added).chain(itself))?;

    let expelled = removed
        .iter()
        .filter(|device| device.principal != committer.principal && new.admits(&device.principal))
        .copied()
        .collect();
    let named = new
        .principals()
        .into_iter()
        .map(|principal| principal.account)
        .filter(|account| old.named(*account).is_none());
    let with_device: BTreeSet<AccountId> = before
        .values()
        .map(|device| device.principal.account)
        .collect();
    let first_devices = added
        .iter()
        .map(|device| device.principal.account)
        .filter(|account| !with_device.contains(account));
    // The committer is never among them. A member has a device in the group, and a policy that it
    // changes names it. A device that joins changes no policy and adds nobody else.
    let newcomers: BTreeSet<AccountId> = named.chain(first_devices).collect();

    Ok(Change {
        committer,
        joined,
        expelled,
        newcomers: newcomers.into_iter().collect(),
        added,
        removed,
        policy: new,
    })
}

/// The rule that a commit or a group breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    /// Additional authenticated data is present.
    AuthenticatedData,
    /// A leaf or a key package has other capabilities, an extension or a foreign credential.
    Leaf,
    /// The root key that a new leaf names has not signed it.
    Credential,
    /// The group context has other extensions than the two permitted ones.
    Context,
    /// The policy itself is invalid.
    Policy(PolicyError),
    /// The conversation belongs to another network.
    Network,
    /// The sender is neither a member nor a device that joins by itself.
    Sender,
    /// The commit refers to a proposal instead of containing it.
    Reference,
    /// A proposal of this type is not allowed here.
    Proposal(ProposalType),
    /// A leaf is removed twice.
    RemovedTwice,
    /// A device that joins by itself removes the leaf of another device.
    ForeignLeaf,
    /// The committer may not change the policy, or not like this.
    PolicyChange,
    /// The policy does not admit the owner of a leaf.
    NotAdmitted,
    /// The committer's leaf changes its credential or its key.
    Committer,
    /// The group has too many devices.
    TooManyDevices,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::AuthenticatedData => "additional authenticated data is not empty",
            Self::Leaf => "a leaf or key package is not in the permitted form",
            Self::Credential => "the root key has not signed the credential of a leaf",
            Self::Context => "the group context is not in the permitted form",
            Self::Policy(error) => return error.fmt(formatter),
            Self::Network => "the conversation belongs to another network",
            Self::Sender => "the sender may not commit",
            Self::Reference => "a proposal is not part of the commit",
            Self::Proposal(kind) => {
                return write!(formatter, "a proposal of type {kind:?} is not allowed here");
            }
            Self::RemovedTwice => "a leaf is removed twice",
            Self::ForeignLeaf => "a joining device removes the leaf of another device",
            Self::PolicyChange => "the committer may not change the policy like this",
            Self::NotAdmitted => "the policy does not admit the owner of a leaf",
            Self::Committer => "the leaf of the committer changes its identity",
            Self::TooManyDevices => "the group has too many devices",
        })
    }
}

impl Error for Violation {}

impl From<PolicyError> for Violation {
    fn from(error: PolicyError) -> Self {
        Self::Policy(error)
    }
}
