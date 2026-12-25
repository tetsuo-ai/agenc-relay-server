//! The form of a group (section 6.1) and what a commit may do (section 6.3).

use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::fmt;

use agenc_relay_conversations::identity::Device;
use agenc_relay_conversations::policy::ConversationPolicy;
use agenc_relay_types::NetworkId;
use mls_rs::client_builder::PaddingMode;
use mls_rs::error::IntoAnyError;
use mls_rs::extension::built_in::RequiredCapabilitiesExt;
use mls_rs::extension::{ExtensionType, MlsExtension as _};
use mls_rs::group::{Capabilities, GroupContext, Roster};
use mls_rs::identity::CredentialType;
use mls_rs::mls_rules::{
    CommitDirection, CommitOptions, CommitSource, EncryptionOptions, ProposalBundle,
};
use mls_rs::{Extension, ExtensionList, MlsRules, ProtocolVersion};

use crate::identity::device_of;
use crate::party::Error;
use crate::provider::SUITE;

/// The extension of the group context that holds the policy.
pub(crate) const POLICY: ExtensionType = ExtensionType::new(0xF1C1);

const MAX_DEVICES: usize = 256;
/// A device skips so many messages in a row that never reached the log.
const MAX_LOST: u32 = 1_000;

/// The rule that a commit or a group breaks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Violation {
    /// Rule 1: a proposal that is not allowed, or not there, or not in the commit itself.
    Proposals,
    /// Rule 2: the committer may not change the policy, or not like this; or the policy is not
    /// one of this network.
    Policy,
    /// Rule 3: the policy does not admit the owner of a leaf.
    Members,
    /// Rule 5: a device that joins by itself removes the leaf of another device.
    OtherDevice,
    /// Rule 6: the committer's leaf changes its credential or its key.
    Committer,
    /// Rule 7: something does not have the form of section 6.1.
    Form,
    /// Rule 7: the root key that a new leaf names has not signed it.
    Credential,
}

impl fmt::Display for Violation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Proposals => "the commit has a proposal that is not allowed",
            Self::Policy => "the policy may not become this one",
            Self::Members => "the policy does not admit the owner of a leaf",
            Self::OtherDevice => "a joining device removes another device",
            Self::Committer => "the committer changes its identity",
            Self::Form => "the form is not the one of section 6.1",
            Self::Credential => "the credential of a leaf is not signed",
        })
    }
}

impl StdError for Violation {}

impl IntoAnyError for Violation {
    fn into_dyn_error(self) -> Result<Box<dyn StdError + Send + Sync>, Self> {
        Ok(Box::new(self))
    }
}

/// The extensions of the group context. Their order is free, and the usual client has them the
/// other way round.
pub(crate) fn context_extensions(policy: &ConversationPolicy) -> Result<ExtensionList, Error> {
    let policy = policy.encode().map_err(Error::other)?;
    let required = required_capabilities().into_extension();
    let required = required.map_err(Error::other)?;
    Ok(vec![Extension::new(POLICY, policy), required].into())
}

fn required_capabilities() -> RequiredCapabilitiesExt {
    RequiredCapabilitiesExt::new(vec![POLICY], Vec::new(), vec![CredentialType::BASIC])
}

/// The policy in the extensions of a group context.
pub(crate) fn policy_of(extensions: &ExtensionList) -> Result<ConversationPolicy, Violation> {
    let required = extensions.get_as().map_err(|_| Violation::Form)?;
    if extensions.len() != 2 || required != Some(required_capabilities()) {
        return Err(Violation::Form);
    }
    let policy = extensions.get(POLICY).ok_or(Violation::Form)?;
    ConversationPolicy::decode(&policy.extension_data).map_err(|_| Violation::Policy)
}

/// A leaf states exactly these capabilities and has no extensions.
pub(crate) fn check_leaf(
    capabilities: &Capabilities,
    extensions: &ExtensionList,
) -> Result<(), Violation> {
    let expected = Capabilities {
        protocol_versions: vec![ProtocolVersion::MLS_10],
        cipher_suites: vec![SUITE],
        extensions: vec![POLICY],
        proposals: Vec::new(),
        credentials: vec![CredentialType::BASIC],
    };
    if *capabilities != expected || !extensions.is_empty() {
        return Err(Violation::Form);
    }
    Ok(())
}

/// What a device checks before it uses a group (section 6.6). mls-rs has checked the signatures
/// and the credentials.
pub(crate) fn check_group(
    context: &GroupContext,
    roster: &Roster<'_>,
    network: NetworkId,
) -> Result<(), Violation> {
    let policy = policy_of(&context.extensions)?;
    if policy.network != network {
        return Err(Violation::Policy);
    }
    let mut devices = Vec::new();
    for member in roster.members_iter() {
        check_leaf(&member.capabilities, &member.extensions)?;
        devices.push(device_of(&member.signing_identity)?);
    }
    check_members(&policy, &devices)
}

fn check_members(policy: &ConversationPolicy, devices: &[Device]) -> Result<(), Violation> {
    if devices.len() > MAX_DEVICES {
        return Err(Violation::Form);
    }
    if !devices
        .iter()
        .all(|device| policy.admits(&device.principal))
    {
        return Err(Violation::Members);
    }
    Ok(())
}

/// Judges the proposals of every commit, also of those that the device makes itself.
///
/// The leaf of the committer (rule 6) is judged by whoever reads the commit, because mls-rs does
/// not show it here. Whether a removal has a reason (rule 4) only the relay can tell.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Rules;

impl MlsRules for Rules {
    type Error = Violation;

    fn filter_proposals(
        &self,
        _: CommitDirection,
        source: CommitSource,
        roster: &Roster<'_>,
        context: &GroupContext,
        proposals: ProposalBundle,
    ) -> Result<ProposalBundle, Violation> {
        let (committer, joins) = match source {
            CommitSource::ExistingMember(member) => (device_of(&member.signing_identity)?, false),
            CommitSource::NewMember(leaf) => (device_of(&leaf)?, true),
        };
        check_kinds(&proposals, joins)?;

        let old = policy_of(&context.extensions)?;
        let new = match proposals.group_context_ext_proposals().first() {
            Some(change) => policy_of(&change.proposal)?,
            None => old.clone(),
        };
        if new != old && !(old.is_admin(&committer.principal) && old.may_become(&new)) {
            return Err(Violation::Policy);
        }

        let removed: BTreeSet<u32> = proposals
            .remove_proposals()
            .iter()
            .map(|remove| remove.proposal.to_remove())
            .collect();
        let mut devices = Vec::new();
        for member in roster.members_iter() {
            let device = device_of(&member.signing_identity)?;
            if !removed.contains(&member.index) {
                devices.push(device);
            } else if joins && device.leaf_hash != committer.leaf_hash {
                return Err(Violation::OtherDevice);
            }
        }
        for add in proposals.add_proposals() {
            let add = &add.proposal;
            check_leaf(&add.capabilities(), &add.leaf_node_extensions())?;
            if !add.key_package_extensions().is_empty() {
                return Err(Violation::Form);
            }
            devices.push(device_of(add.signing_identity())?);
        }
        devices.extend(joins.then_some(committer));
        check_members(&new, &devices)?;
        Ok(proposals)
    }

    /// Every commit renews the keys of the committer. The relay gets the ratchet tree on its own,
    /// so that a Welcome does not carry it.
    fn commit_options(
        &self,
        _: &Roster<'_>,
        _: &GroupContext,
        _: &ProposalBundle,
    ) -> Result<CommitOptions, Violation> {
        Ok(CommitOptions::new()
            .with_path_required(true)
            .with_ratchet_tree_extension(false)
            .with_single_welcome_message(true)
            .with_allow_external_commit(true))
    }

    /// How far the key of the next message may be away.
    fn max_ratchet_back_history(&self) -> u32 {
        MAX_LOST
    }

    /// Commits are public. The [suite](crate::provider::Suite) pads the messages.
    fn encryption_options(
        &self,
        _: &Roster<'_>,
        _: &GroupContext,
    ) -> Result<EncryptionOptions, Violation> {
        Ok(EncryptionOptions::new(false, PaddingMode::None))
    }
}

/// Rule 1. `joins` says that the committer adds itself, with an external commit.
///
/// All proposals here stand in the commit itself: a device never reads one on its own, so that
/// mls-rs refuses a commit that refers to one.
fn check_kinds(proposals: &ProposalBundle, joins: bool) -> Result<(), Violation> {
    let removes = proposals.remove_proposals().len();
    let are_allowed = if joins {
        let entries = proposals.external_init_proposals().len();
        entries == 1 && removes <= 1 && proposals.length() == entries + removes
    } else {
        let adds = proposals.add_proposals().len();
        let changes = proposals.group_context_ext_proposals().len();
        changes <= 1 && proposals.length() == adds + removes + changes
    };
    are_allowed.then_some(()).ok_or(Violation::Proposals)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use agenc_relay_testkit::account_id;
    use agenc_relay_testkit::chats::{Person, open_channel};
    use mls_rs::group::Sender;
    use mls_rs::group::proposal::{Proposal, RemoveProposal};
    use mls_rs::mls_rs_codec::MlsDecode as _;
    use mls_rs::mls_rules::ProposalSource;

    use super::*;

    /// mls-rs makes no commit with the wrong numbers, so no other test shows them.
    #[test]
    fn rule_1_also_counts_the_proposals() {
        let remove = Proposal::Remove(RemoveProposal::removing(1).unwrap());
        let change = Proposal::GroupContextExtensions(ExtensionList::new());
        // `external_init` with an empty output.
        let entry = Proposal::mls_decode(&mut [0, 6, 0].as_slice()).unwrap();
        for (joins, proposals, are_allowed) in [
            (false, vec![], true),
            (false, vec![&remove, &remove, &change], true),
            (false, vec![&change, &change], false),
            (false, vec![&entry], false),
            (true, vec![&entry], true),
            (true, vec![&entry, &remove], true),
            (true, vec![&remove], false),
            (true, vec![&entry, &entry], false),
            (true, vec![&entry, &remove, &remove], false),
            (true, vec![&entry, &change], false),
        ] {
            let mut bundle = ProposalBundle::default();
            for proposal in &proposals {
                let proposal = Proposal::clone(proposal);
                bundle.add(proposal, Sender::Member(0), ProposalSource::ByValue);
            }
            let judged = check_kinds(&bundle, joins);
            assert_eq!(judged.is_ok(), are_allowed, "{joins}: {proposals:?}");
        }
    }

    #[test]
    fn a_group_has_at_most_256_devices() {
        let network = NetworkId::from_bytes([7; 32]);
        let owner = Person::new(network, account_id(1), 1).principal();
        let policy = ConversationPolicy::channel(network, open_channel("#talk", &[owner]));
        let device = Device::new(owner, b"key");
        for (number, verdict) in [(256, Ok(())), (257, Err(Violation::Form))] {
            assert_eq!(check_members(&policy, &vec![device; number]), verdict);
        }
    }

    #[test]
    fn every_list_of_capabilities_is_exact() {
        let none = ExtensionList::new();
        let good = Capabilities {
            protocol_versions: vec![1.into()],
            cipher_suites: vec![0x0020.into()],
            extensions: vec![0xF1C1.into()],
            proposals: Vec::new(),
            credentials: vec![1.into()],
        };
        assert_eq!(check_leaf(&good, &none), Ok(()));
        let changes: [fn(&mut Capabilities); 6] = [
            |more| more.protocol_versions.push(2.into()),
            |more| more.cipher_suites.push(1.into()),
            |more| more.extensions.push(0xF1C2.into()),
            |more| more.proposals.push(8.into()),
            |more| more.credentials.push(2.into()),
            |fewer| fewer.credentials.clear(),
        ];
        for (number, change) in changes.into_iter().enumerate() {
            let mut other = good.clone();
            change(&mut other);
            assert_eq!(check_leaf(&other, &none), Err(Violation::Form), "{number}");
        }
    }
}
