#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! What the relay refuses, and what a client refuses that gets it from a relay which let it in.

mod common;

use std::ops::Range;

use agenc_relay_conversations::check::{Checker, Refusal, commit_epoch, message_epoch};
use agenc_relay_conversations::client::{Client, Edit, Error};
use agenc_relay_conversations::identity::{self, ConversationId, Device, Principal};
use agenc_relay_conversations::policy::{
    Channel, ConversationPolicy, JoinRule, Kind, PolicyError, Role,
};
use agenc_relay_conversations::rules::{
    POLICY_EXTENSION, SUITE, Violation, authorize, capabilities,
};
use agenc_relay_conversations::service::{
    Commit, Create, Event, Failure, GroupObject, Send, WelcomeObject,
};
use agenc_relay_conversations::{Encoded as _, EncodingError, check};
use agenc_relay_types::NetworkId;
use common::kit::{Backend, Crypto, Kit};
use common::*;
use openmls::prelude::{
    AddProposal, BasicCredential, Capabilities, Ciphersuite, CommitBuilder, CommitMessageBundle,
    ConfirmationTag, CredentialType, CredentialWithKey, CustomProposal, Extension, ExtensionType,
    Extensions, ExternalInitProposal, ExternalPsk, ExternalSender, GroupContext, GroupId, Initial,
    KeyPackage, LeafNodeIndex, LeafNodeLifetimePolicy, LeafNodeParameters, Lifetime, MlsGroup,
    MlsGroupJoinConfig, MlsMessageIn, MlsMessageOut, NewSignerBundle,
    PURE_PLAINTEXT_WIRE_FORMAT_POLICY, PreSharedKeyId, PreSharedKeyProposal,
    ProcessedMessageContent, Proposal, ProposalType, ProtocolVersion, Psk, RatchetTreeIn,
    ReInitProposal, RemoveProposal, RequiredCapabilitiesExtension, SignContent, UnknownExtension,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::MemoryStorage;
use openmls_traits::OpenMlsProvider as _;
use openmls_traits::signatures::Signer as _;
use tls_codec::{Deserialize as _, Serialize, VLBytes};

const ANN: u16 = 1;
const BOB: u16 = 2;
const CAT: u16 = 3;
const DAN: u16 = 4;

struct Scene {
    rosters: Rosters,
    relay: Relay,
    /// The admin.
    ann: Phone,
    bob: Phone,
    cat: Phone,
}

fn people() -> [Principal; 3] {
    [person(ANN), person(BOB), person(CAT)]
}

/// A channel of three people. Cat uses the other crypto library.
fn scene() -> Scene {
    let rosters = Rosters::default();
    let mut ann = Phone::new(person(ANN), &rosters);
    let mut bob = Phone::new(person(BOB), &rosters);
    let mut cat = Phone::with(Backend::Rust, person(CAT), &rosters);
    let mut relay = ann.create(&edited(|_| {}), &rosters);
    ann.add(&mut relay, &mut [&mut bob, &mut cat]);
    Scene {
        rosters,
        relay,
        ann,
        bob,
        cat,
    }
}

/// The policy of the scene with a change.
fn edited(change: impl FnOnce(&mut Channel)) -> ConversationPolicy {
    let mut channel = channel(&people(), JoinRule::Invited);
    change(&mut channel);
    policy(channel)
}

fn bytes(value: &impl Serialize) -> Vec<u8> {
    value.tls_serialize_detached().unwrap()
}

fn request(bundle: CommitMessageBundle) -> Commit {
    let (commit, welcome, info) = bundle.into_messages();
    Commit {
        conversation: CONVERSATION,
        after: 0,
        commit: bytes(&commit),
        group_info: bytes(&info.unwrap()),
        welcome: welcome.as_ref().map(bytes).unwrap_or_default(),
    }
}

/// What a device with this leaf key shows in a group.
fn show(credential: &identity::Credential, leaf_key: &[u8]) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(credential.encode().unwrap()).into(),
        signature_key: leaf_key.into(),
    }
}

fn credential(phone: &Phone) -> CredentialWithKey {
    show(&phone.credential, phone.client().leaf_key)
}

/// A commit without any check on the sender's side.
#[track_caller]
fn craft(
    phone: &mut Phone,
    change: impl for<'a> FnOnce(CommitBuilder<'a, Initial>) -> CommitBuilder<'a, Initial>,
) -> Commit {
    try_craft(phone, change).expect("OpenMLS does not build this commit")
}

fn try_craft(
    phone: &mut Phone,
    change: impl for<'a> FnOnce(CommitBuilder<'a, Initial>) -> CommitBuilder<'a, Initial>,
) -> Result<Commit, String> {
    let (kit, signer) = (&phone.kit, &phone.signer);
    let group = phone.group.as_mut().unwrap();
    group.clear_pending_commit(kit.storage()).unwrap();
    let builder = group
        .commit_builder()
        .leaf_node_lifetime_policy(LeafNodeLifetimePolicy::VerifyAt(NOW / 1_000));
    let bundle = change(builder)
        .load_psks(kit.storage())
        .map_err(|error| format!("{error:?}"))?
        .create_group_info(true)
        .use_ratchet_tree_extension(false)
        .build(kit.rand(), kit.crypto(), signer, |_| true)
        .map_err(|error| format!("{error:?}"))?
        .stage_commit(kit)
        .map_err(|error| format!("{error:?}"))?;
    Ok(request(bundle))
}

/// A commit that changes the policy without any check.
#[track_caller]
fn craft_policy(phone: &mut Phone, extensions: Extensions<GroupContext>) -> Commit {
    craft(phone, |commit| {
        commit.propose_group_context_extensions(extensions).unwrap()
    })
}

/// An external commit without any check on the sender's side.
fn craft_join(
    phone: &Phone,
    relay: &Relay,
    leaf: LeafNodeParameters,
    extra: Vec<Proposal>,
) -> Commit {
    let config = MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .build();
    let (_, bundle) = MlsGroup::external_commit_builder()
        .with_ratchet_tree(RatchetTreeIn::tls_deserialize_exact(&relay.group.ratchet_tree).unwrap())
        .with_config(config)
        .skip_lifetime_validation()
        .build_group(
            &phone.kit,
            read_group_info(&relay.group.group_info),
            credential(phone),
        )
        .unwrap()
        .leaf_node_parameters(leaf)
        .add_proposals(extra)
        .load_psks(phone.kit.storage())
        .unwrap()
        .create_group_info(true)
        .use_ratchet_tree_extension(false)
        .build(phone.kit.rand(), phone.kit.crypto(), &phone.signer, |_| {
            true
        })
        .unwrap()
        .finalize(&phone.kit)
        .unwrap();
    request(bundle)
}

/// Length of an encoded signature of a leaf key: two bytes for its length, and the signature.
const SIGNATURE_BYTES: usize = 2 + 2_420;

/// The commit with one more proposal, which stands in the commit itself.
fn with_proposal(phone: &Phone, relay: &Relay, commit: &Commit, proposal: Vec<u8>) -> Commit {
    rewritten(phone, relay, commit, |proposals, _| {
        if !proposal.is_empty() {
            proposals.push(1);
            proposals.extend(proposal);
        }
    })
}

/// The commit after a change of its list of proposals and its path. This is for commits that
/// OpenMLS does not build: the test edits the bytes and lets the device sign them again.
fn rewritten(
    phone: &Phone,
    relay: &Relay,
    commit: &Commit,
    change: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>),
) -> Commit {
    // The version, the wire format, the group ID and the epoch stand before the sender. The commit
    // of a member names its leaf and ends with a membership tag, which the relay cannot check.
    const SENDER: usize = 4 + 33 + 8;
    let (sender, tags) = match commit.commit[SENDER] {
        1 => (5, 2 * 49),
        _ => (1, 49),
    };
    // The length of the additional data, which is 0, and the type of the content.
    let (head, mut rest) = commit.commit.split_at(SENDER + sender + 2);
    let mut proposals: Vec<u8> = VLBytes::tls_deserialize(&mut rest).unwrap().into();
    let (rest, tags) = rest.split_at(rest.len() - tags);
    let mut path = rest[..rest.len() - SIGNATURE_BYTES].to_vec();
    change(&mut proposals, &mut path);
    let content = [head, &vector(&proposals), &path].concat();
    let context = bytes(read_group_info(&relay.group.group_info).group_context());
    let signed = [content.as_slice(), &context].concat();
    let to_sign = SignContent::new("FramedContentTBS", signed.into());
    let signature = phone.signer.sign(&bytes(&to_sign)).unwrap();
    Commit {
        commit: [content.as_slice(), &vector(&signature), tags].concat(),
        ..commit.clone()
    }
}

fn good_leaf() -> LeafNodeParameters {
    LeafNodeParameters::builder()
        .with_capabilities(capabilities())
        .build()
}

fn remove(index: LeafNodeIndex) -> Proposal {
    let index = index.u32().to_be_bytes();
    Proposal::Remove(Box::new(
        RemoveProposal::tls_deserialize_exact(index).unwrap(),
    ))
}

fn add(package: &[u8]) -> Proposal {
    Proposal::Add(Box::new(AddProposal::from(read_key_package(package))))
}

/// The encoding of a proposal that replaces the policy. OpenMLS has no public constructor for it.
fn replace_policy(policy: &ConversationPolicy) -> Vec<u8> {
    let extensions = context(policy.encode().unwrap());
    [vec![0, 7], bytes(&extensions)].concat()
}

fn required_capabilities() -> RequiredCapabilitiesExtension {
    RequiredCapabilitiesExtension::new(
        &[ExtensionType::Unknown(POLICY_EXTENSION)],
        &[],
        &[CredentialType::Basic],
    )
}

fn policy_extension(policy: Vec<u8>) -> Extension {
    Extension::Unknown(POLICY_EXTENSION, UnknownExtension(policy))
}

/// The extensions of a group context with these bytes as the policy.
fn context(policy: Vec<u8>) -> Extensions<GroupContext> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(required_capabilities()),
        policy_extension(policy),
    ])
    .unwrap()
}

/// Capabilities with one extension more than permitted.
fn more_capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[SUITE]),
        Some(&[
            ExtensionType::Unknown(POLICY_EXTENSION),
            ExtensionType::Unknown(0xF0F0),
        ]),
        Some(&[]),
        Some(&[CredentialType::Basic]),
    )
}

/// The relay refuses the commit and a client refuses it too, for the same reason and without a
/// change of its state. The client blames nobody: the relay should not have let it in.
#[track_caller]
fn refused_by_both(
    relay: &Relay,
    sender: &Phone,
    reader: &mut Phone,
    commit: &Commit,
    expected: Violation,
) {
    let refusal = relay.check(&sender.device, commit).unwrap_err();
    assert_eq!(refusal, Refusal::Rule(expected));
    let before = (reader.epoch(), reader.kit.snapshot());
    let error = reader
        .read(&Event::Commit(commit.commit.clone()))
        .unwrap_err();
    assert_eq!(error, Error::Rule(expected));
    assert!(
        (reader.epoch(), reader.kit.snapshot()) == before,
        "the refusal changed the state"
    );
    assert_eq!(reader.author(&commit.commit), None);
}

/// OpenMLS or a check on the whole refuses, and the answer to the client is `invalid`.
#[track_caller]
fn invalid(refusal: Result<impl std::fmt::Debug, Refusal>) -> String {
    let refusal = refusal.unwrap_err();
    assert!(matches!(refusal, Refusal::Invalid(_)), "{refusal:?}");
    let answer = refusal.answer(5, 6);
    assert!(matches!(answer, Failure::Invalid { .. }), "{answer:?}");
    refusal.to_string()
}

#[test]
fn only_an_admin_changes_the_policy_and_not_everything() {
    let mut scene = scene();
    let coup = |channel: &mut Channel| {
        for participant in &mut channel.participants {
            participant.role = if participant.principal == person(BOB) {
                Role::Admin
            } else {
                Role::Member
            };
        }
    };
    let mut elsewhere = edited(|_| {});
    elsewhere.network = NetworkId::from_bytes([8; 32]);
    for (by_admin, new) in [
        (false, edited(|channel| channel.topic = "mine now".into())),
        (false, edited(coup)),
        (true, edited(|channel| channel.name = "#other".into())),
        (true, elsewhere),
        (true, direct(ANN, BOB)),
    ] {
        let sender = if by_admin {
            &mut scene.ann
        } else {
            &mut scene.bob
        };
        let commit = craft_policy(sender, context(new.encode().unwrap()));
        let sender = if by_admin { &scene.ann } else { &scene.bob };
        refused_by_both(
            &scene.relay,
            sender,
            &mut scene.cat,
            &commit,
            Violation::PolicyChange,
        );
    }

    // A client does not even prepare such a commit.
    let edit = Edit {
        policy: Some(edited(|channel| channel.topic = "mine now".into())),
        ..Edit::default()
    };
    scene.bob.discard();
    assert_eq!(
        scene.bob.prepare(edit),
        Err(Error::Rule(Violation::PolicyChange))
    );
    assert!(scene.bob.group().pending_commit().is_none());

    // The same policy once more is not a change.
    let same = context(edited(|_| {}).encode().unwrap());
    let commit = craft_policy(&mut scene.bob, same);
    scene.relay.check(&scene.bob.device, &commit).unwrap();
}

#[test]
fn the_new_policy_is_valid() {
    let mut scene = scene();
    let headless = edited(|channel| {
        for participant in &mut channel.participants {
            participant.role = Role::Member;
        }
    });
    let banned = edited(|channel| channel.banned = vec![account(BOB)]);
    let good = edited(|_| {}).encode().unwrap();
    let too_long = {
        // The topic "tests" grows to 391 bytes. Its length then takes two bytes.
        let position = 34 + 5;
        assert_eq!(&good[position..position + 6], b"\x05tests");
        let topic = [&[0x41, 0x87][..], &[b'x'; 391]].concat();
        [&good[..position], &topic, &good[position + 6..]].concat()
    };
    for (policy, expected, answer_is_limit) in [
        (bytes(&headless), PolicyError::Participants, false),
        (bytes(&banned), PolicyError::Banned, false),
        (
            [good.as_slice(), &[0]].concat(),
            PolicyError::Encoding(EncodingError::Malformed),
            false,
        ),
        (too_long, PolicyError::Encoding(EncodingError::Limit), true),
    ] {
        let commit = craft_policy(&mut scene.ann, context(policy));
        let expected = Violation::Policy(expected);
        refused_by_both(&scene.relay, &scene.ann, &mut scene.cat, &commit, expected);
        let answer = Refusal::Rule(expected).answer(0, 0);
        assert_eq!(answer == Failure::Limit, answer_is_limit);
    }
}

/// The crate says which removed devices the policy still admits, and the relay decides about them.
#[test]
fn a_member_removes_only_what_the_relay_allows() {
    let Scene {
        rosters: _rosters,
        mut relay,
        mut ann,
        mut bob,
        mut cat,
    } = scene();
    // Not even an admin removes a certified device of a person who is admitted and has not left.
    for (sender, target) in [(&mut bob, ann.device), (&mut ann, cat.device)] {
        let edit = Edit {
            remove: vec![target],
            ..Edit::default()
        };
        let commit = sender.prepare(edit).unwrap();
        let next = relay.check(&sender.device, &commit).unwrap();
        assert_eq!(next.change.expelled, [target]);
        assert!(matches!(
            relay.commit(&sender.device, &commit),
            Err(Failure::Invalid { .. })
        ));
        sender.discard();
    }
    // Once the device is unlinked, every member may.
    relay.unlink(&cat.device);
    let change = bob.remove(&mut relay, &[cat.device]);
    assert_eq!(change.expelled, [cat.device]);
    assert!(matches!(cat.sync(&relay).pop(), Some(Read::Removed(_))));
    assert_talk(&mut relay, &mut [&mut ann, &mut bob]);
}

#[test]
fn nobody_adds_a_stranger() {
    let mut scene = scene();
    let dan = Phone::new(person(DAN), &scene.rosters);
    let package = read_key_package(&dan.package().package.0);
    let commit = craft(&mut scene.bob, |commit| commit.propose_adds([package]));
    refused_by_both(
        &scene.relay,
        &scene.bob,
        &mut scene.cat,
        &commit,
        Violation::NotAdmitted,
    );
}

/// A device was unlinked between the claim of its key package and the commit that adds it.
#[test]
fn an_uncertified_device_is_refused_by_the_relay_and_seen_by_a_client() {
    let Scene {
        rosters,
        mut relay,
        mut bob,
        mut cat,
        ..
    } = scene();
    let laptop = Phone::new(person(BOB), &rosters);
    let claimed = laptop.package();
    let old_roster = rosters.get(account(BOB)).unwrap();
    rosters.unlink(&laptop.device);
    let new_roster = rosters.get(account(BOB)).unwrap();
    assert!(matches!(
        bob.client().check_package(&claimed, &new_roster, NOW),
        Err(Error::Mls(_))
    ));

    let package = bob
        .client()
        .check_package(&claimed, &old_roster, NOW)
        .unwrap();
    let commit = bob
        .prepare(Edit {
            add: vec![package],
            ..Edit::default()
        })
        .unwrap();
    assert_eq!(
        relay.commit(&bob.device, &commit),
        Err(Failure::Stale { epoch: 1, head: 1 })
    );
    let read = cat.read(&Event::Commit(commit.commit)).unwrap();
    assert!(matches!(read, Read::Changed(change) if change.added == [laptop.device]));
    assert_eq!(cat.uncertified(&rosters), [laptop.device]);
}

/// A claimed key package is used only for the device and the account that it was claimed for.
#[test]
fn a_claimed_key_package_belongs_to_the_device() {
    let Scene { rosters, bob, .. } = scene();
    let roster = rosters.get(account(BOB)).unwrap();
    let laptop = Phone::new(person(BOB), &Rosters::default());
    let check = |claimed, now| bob.client().check_package(&claimed, &roster, now).is_ok();
    assert!(check(bob.package(), NOW));
    // Not listed, and listed under another name.
    assert!(!check(laptop.package(), NOW));
    let mut claimed = laptop.package();
    claimed.device = bob.device.id();
    assert!(!check(claimed, NOW));
    let mut claimed = bob.package();
    claimed.device = laptop.device.id();
    assert!(!check(claimed, NOW));
    // Of another account, not yet valid, expired.
    assert!(!check(Phone::new(person(CAT), &rosters).package(), NOW));
    assert!(!check(bob.package(), NOW - DAY));
    assert!(!check(bob.package(), NOW + 85 * DAY));
}

fn shared_key(phones: [&Phone; 2]) -> PreSharedKeyId {
    let psk = PreSharedKeyId::new(
        SUITE,
        phones[0].kit.rand(),
        Psk::External(ExternalPsk::new(b"shared".to_vec())),
    )
    .unwrap();
    for phone in phones {
        psk.store(&phone.kit, b"secret").unwrap();
    }
    psk
}

#[test]
fn proposals_of_other_types() {
    let mut scene = scene();

    // A pre-shared key that both of them know.
    let psk = shared_key([&scene.bob, &scene.cat]);
    let commit = craft(&mut scene.bob, |commit| {
        commit.propose_psks([psk.clone()]).unwrap()
    });
    let expected = Violation::Proposal(ProposalType::PreSharedKey);
    refused_by_both(&scene.relay, &scene.bob, &mut scene.cat, &commit, expected);

    // The end of the group.
    let reinit = ReInitProposal::new(
        GroupId::from_slice(&[1; 32]),
        ProtocolVersion::Mls10,
        SUITE,
        context(edited(|_| {}).encode().unwrap()),
    );
    let commit = craft(&mut scene.bob, |commit| {
        commit.add_proposal(Proposal::re_init(reinit))
    });
    let expected = Violation::Proposal(ProposalType::Reinit);
    refused_by_both(&scene.relay, &scene.bob, &mut scene.cat, &commit, expected);
}

/// OpenMLS does not build these commits, but a member with another program does.
#[test]
fn proposals_that_do_not_belong_together() {
    let mut scene = scene();
    let laptop = Phone::new(person(BOB), &scene.rosters);
    let [package, second] = [0, 1].map(|_| laptop.package().package.0);
    let [ann, bob] = [scene.ann.device, scene.bob.device].map(|device| scene.ann.leaf_of(&device));
    let update = craft(&mut scene.bob, |commit| commit.force_self_update(true));
    let removal = craft(&mut scene.bob, |commit| commit.add_proposal(remove(ann)));
    let adding = craft(&mut scene.bob, |commit| commit.add_proposal(add(&package)));
    let topic = |topic: &str| edited(|channel| channel.topic = topic.into());
    let policy = context(topic("one").encode().unwrap());
    let policy = craft_policy(&mut scene.ann, policy);

    let relay = &scene.relay;
    for (author, commit) in [
        (&scene.bob, &update),
        (&scene.bob, &removal),
        (&scene.bob, &adding),
        (&scene.ann, &policy),
    ] {
        relay.check(&author.device, commit).unwrap();
        // The signature does not depend on chance, so this is the same commit.
        assert_eq!(with_proposal(author, relay, commit, vec![]), *commit);
    }

    let unknown = CustomProposal::new(0xF0F0, vec![1]);
    let external = ExternalInitProposal::from(vec![0; 1_120]);
    for (author, commit, proposal, expected) in [
        (
            &scene.bob,
            &update,
            bytes(&Proposal::SelfRemove),
            "The proposal type is not supported by all group members.",
        ),
        (
            &scene.bob,
            &update,
            bytes(&Proposal::Custom(Box::new(unknown))),
            "The proposal type is not supported by all group members.",
        ),
        (
            &scene.bob,
            &update,
            bytes(&Proposal::ExternalInit(Box::new(external))),
            "Found ExternalInit proposal in regular commit",
        ),
        (
            &scene.bob,
            &update,
            bytes(&remove(bob)),
            "The committer can't remove themselves.",
        ),
        (
            &scene.bob,
            &update,
            bytes(&remove(LeafNodeIndex::new(3))),
            "The remove proposal referenced a non-existing member.",
        ),
        (
            &scene.bob,
            &adding,
            bytes(&add(&second)),
            "Duplicate signature key in proposals and group.",
        ),
        (
            &scene.ann,
            &policy,
            replace_policy(&topic("two")),
            "Commit has more than one GroupContextExtensions proposal.",
        ),
    ] {
        let commit = with_proposal(author, relay, commit, proposal);
        assert_eq!(invalid(relay.check(&author.device, &commit)), expected);
    }

    // The same proposal twice counts once.
    for (commit, proposal, removed, added) in [
        (&removal, remove(ann), vec![scene.ann.device], vec![]),
        (&adding, add(&package), vec![], vec![laptop.device]),
    ] {
        let mut commit = with_proposal(&scene.bob, relay, commit, bytes(&proposal));
        let reason = "the group information does not match the commit";
        assert_eq!(invalid(relay.check(&scene.bob.device, &commit)), reason);
        let group = relay.group_after(&commit.commit).unwrap();
        let forgery = Forgery {
            context: Some(group.group_context().clone()),
            ..Forgery::default()
        };
        let tag = group.confirmation_tag();
        commit.group_info = forge_group_info(&commit.group_info, tag, forgery, &scene.bob.signer);
        let change = relay.check(&scene.bob.device, &commit).unwrap().change;
        assert_eq!((change.removed, change.added), (removed, added));
    }
}

/// All proposals stand in the commit itself. The relay takes no single proposal, so a commit that
/// refers to one refers to something that nobody has.
#[test]
fn proposals_by_reference() {
    let mut scene = scene();
    let target = scene.bob.leaf_of(&scene.ann.device);
    let proposal = {
        let (kit, signer) = (&scene.bob.kit, &scene.bob.signer);
        let group = scene.bob.group.as_mut().unwrap();
        let (proposal, _) = group.propose_remove_member(kit, signer, target).unwrap();
        bytes(&proposal)
    };
    // The proposal instead of a commit.
    let alone = Commit {
        conversation: CONVERSATION,
        after: 0,
        commit: proposal.clone(),
        group_info: scene.relay.group.group_info.clone(),
        welcome: Vec::new(),
    };
    let reason = "not a commit of this conversation";
    assert_eq!(
        invalid(scene.relay.check(&scene.bob.device, &alone)),
        reason
    );
    let error = scene
        .cat
        .read(&Event::Commit(proposal.clone()))
        .unwrap_err();
    assert_eq!(error.to_string(), reason);

    // The commit that refers to it.
    let commit = craft(&mut scene.bob, |commit| commit);
    invalid(scene.relay.check(&scene.bob.device, &commit));
    let error = scene
        .cat
        .read(&Event::Commit(commit.commit.clone()))
        .unwrap_err();
    assert!(matches!(error, Error::Mls(_)));

    // Even if the proposal were in the store, the rules would refuse the commit.
    let mut group = scene.relay.public_group().unwrap();
    let process = |group: &mut openmls::prelude::PublicGroup, bytes: &[u8]| {
        let message = MlsMessageIn::tls_deserialize_exact(bytes)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        group.process_message(&scene.relay.crypto, message).unwrap()
    };
    let processed = process(&mut group, &proposal);
    let ProcessedMessageContent::ProposalMessage(queued) = processed.into_content() else {
        panic!("not a proposal");
    };
    group
        .add_proposal(&MemoryStorage::default(), *queued)
        .unwrap();
    let processed = process(&mut group, &commit.commit);
    let ProcessedMessageContent::StagedCommitMessage(staged) = processed.content() else {
        panic!("not a commit");
    };
    assert_eq!(
        authorize(&group, &processed, staged),
        Err(Violation::Reference)
    );
}

#[test]
fn a_joining_device_removes_only_itself_and_brings_nothing_else() {
    let Scene {
        rosters,
        mut relay,
        mut ann,
        mut bob,
        mut cat,
    } = scene();
    // Leaf 1 becomes blank. The builder of OpenMLS picks the place of the new leaf before it looks
    // at additional removes, so it can only build a commit that removes a leaf to the right of the
    // first blank one.
    let mut tablet = Phone::new(person(BOB), &rosters);
    bob.add(&mut relay, &mut [&mut tablet]);
    relay.unlink(&bob.device);
    cat.remove(&mut relay, &[bob.device]);
    ann.sync(&relay);

    // A new device of Bob removes Cat, or his own tablet.
    let laptop = Phone::new(person(BOB), &rosters);
    for victim in [cat.device, tablet.device] {
        let target = ann.leaf_of(&victim);
        let commit = craft_join(&laptop, &relay, good_leaf(), vec![remove(target)]);
        refused_by_both(&relay, &laptop, &mut ann, &commit, Violation::ForeignLeaf);
    }

    // It brings a pre-shared key.
    let psk = shared_key([&laptop, &ann]);
    let psk = Proposal::PreSharedKey(Box::new(PreSharedKeyProposal::new(psk)));
    let commit = craft_join(&laptop, &relay, good_leaf(), vec![psk]);
    let expected = Violation::Proposal(ProposalType::PreSharedKey);
    refused_by_both(&relay, &laptop, &mut ann, &commit, expected);

    // Its leaf has another form.
    let leaf = LeafNodeParameters::builder()
        .with_capabilities(more_capabilities())
        .build();
    let commit = craft_join(&laptop, &relay, leaf, vec![]);
    refused_by_both(&relay, &laptop, &mut ann, &commit, Violation::Leaf);

    // A stranger joins.
    let dan = Phone::new(person(DAN), &rosters);
    let commit = craft_join(&dan, &relay, good_leaf(), vec![]);
    refused_by_both(&relay, &dan, &mut ann, &commit, Violation::NotAdmitted);

    // MLS allows one remove. OpenMLS builds a commit with two, and refuses to read it.
    let two = [cat.device, tablet.device].map(|device| remove(ann.leaf_of(&device)));
    let commit = craft_join(&laptop, &relay, good_leaf(), two.to_vec());
    invalid(relay.check(&laptop.device, &commit));
    let error = ann.read(&Event::Commit(commit.commit)).unwrap_err();
    assert!(matches!(error, Error::Mls(_)));

    // Nothing of this has hurt anybody.
    let mut laptop = laptop;
    laptop.join(&mut relay).unwrap();
    assert_talk(
        &mut relay,
        &mut [&mut ann, &mut cat, &mut tablet, &mut laptop],
    );
}

/// A device that comes back takes its older leaf out with the same commit.
#[test]
fn a_device_has_one_leaf() {
    let Scene {
        relay,
        bob,
        mut cat,
        ..
    } = scene();
    let commit = craft_join(&bob, &relay, good_leaf(), vec![]);
    relay.check(&bob.device, &commit).unwrap();
    // The new leaf stands in the place of the older one. If that one stays, it gets the next place,
    // which its signature covers.
    let place = cat.leaf_of(&bob.device);
    let group = relay.group_after(&commit.commit).unwrap();
    let leaf = bytes(group.leaf(place).unwrap());
    let content = &leaf[..leaf.len() - SIGNATURE_BYTES];
    let next_place = 3_u32.to_be_bytes();
    let signed = [content, &vector(CONVERSATION.as_bytes()), &next_place].concat();
    let to_sign = SignContent::new("LeafNodeTBS", signed.into());
    let signature = bob.signer.sign(&bytes(&to_sign)).unwrap();
    let new_leaf = [content, &vector(&signature)].concat();
    let commit = rewritten(&bob, &relay, &commit, |proposals, path| {
        let remove = [&[1], bytes(&remove(place)).as_slice()].concat();
        let start = proposals
            .windows(remove.len())
            .position(|window| window == remove)
            .expect("the commit does not remove the older leaf");
        proposals.drain(start..start + remove.len());
        // The path starts with a byte that says that there is one.
        let there = path.splice(1..=leaf.len(), new_leaf);
        assert!(there.eq(leaf.iter().copied()));
    });
    let reason = "Duplicate signature key in proposals and group.";
    assert_eq!(invalid(relay.check(&bob.device, &commit)), reason);
    let error = cat.read(&Event::Commit(commit.commit)).unwrap_err();
    assert_eq!(error.to_string(), reason);
}

/// Somebody who may join does not change the policy with the same commit, for example to become an
/// admin, and does not bring others.
#[test]
fn nobody_joins_and_changes_something_else() {
    let Scene {
        rosters,
        relay,
        mut cat,
        ..
    } = scene();
    let laptop = Phone::new(person(BOB), &rosters);
    let commit = craft_join(&laptop, &relay, good_leaf(), vec![]);
    relay.check(&laptop.device, &commit).unwrap();
    assert_eq!(with_proposal(&laptop, &relay, &commit, vec![]), commit);

    let coup = edited(|channel| channel.participants[1].role = Role::Admin);
    let friend = Phone::new(person(CAT), &rosters).package().package.0;
    for proposal in [replace_policy(&coup), bytes(&add(&friend))] {
        let commit = with_proposal(&laptop, &relay, &commit, proposal);
        let reason = "Found inline Add or Update proposals.";
        assert_eq!(invalid(relay.check(&laptop.device, &commit)), reason);
        let error = cat.read(&Event::Commit(commit.commit)).unwrap_err();
        assert_eq!(error.to_string(), reason);
    }
}

#[test]
fn a_leaf_keeps_its_identity_and_its_form() {
    let mut scene = scene();

    // Another principal, and another credential of the same one.
    let leaf_key = scene.bob.client().leaf_key.to_vec();
    for principal in [person(ANN), person(BOB)] {
        let other = show(&sign_credential(&principal, &leaf_key), &leaf_key);
        let commit = craft(&mut scene.bob, |commit| {
            commit.leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_credential_with_key(other)
                    .build(),
            )
        });
        refused_by_both(
            &scene.relay,
            &scene.bob,
            &mut scene.cat,
            &commit,
            Violation::Committer,
        );
    }

    // Another signature key, with a credential for it and still with the old one.
    let new = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
    let for_the_new_key = sign_credential(&person(BOB), new.public());
    let the_old_one = scene.bob.client().credential.clone();
    for credential in [for_the_new_key, the_old_one] {
        let bundle = {
            let (kit, signer) = (&scene.bob.kit, &scene.bob.signer);
            let group = scene.bob.group.as_mut().unwrap();
            group.clear_pending_commit(kit.storage()).unwrap();
            group
                .commit_builder()
                .load_psks(kit.storage())
                .unwrap()
                .create_group_info(true)
                .use_ratchet_tree_extension(false)
                .build_with_new_signer(
                    kit.rand(),
                    kit.crypto(),
                    signer,
                    NewSignerBundle {
                        signer: &new,
                        credential_with_key: show(&credential, new.public()),
                    },
                    |_| true,
                )
                .unwrap()
                .stage_commit(kit)
                .unwrap()
        };
        refused_by_both(
            &scene.relay,
            &scene.bob,
            &mut scene.cat,
            &request(bundle),
            Violation::Committer,
        );
    }

    // Another set of capabilities, 100 kB of ballast that nobody ever looks at, and an extension
    // of the one type that the leaf supports.
    let extension = |kind, length| {
        let extension = Extension::Unknown(kind, UnknownExtension(vec![0; length]));
        Extensions::from_vec(vec![extension]).unwrap()
    };
    for (capabilities, extensions) in [
        (more_capabilities(), None),
        (more_capabilities(), Some(extension(0xF0F0, 100_000))),
        (capabilities(), Some(extension(POLICY_EXTENSION, 1))),
    ] {
        let mut leaf = LeafNodeParameters::builder().with_capabilities(capabilities);
        if let Some(extensions) = extensions {
            leaf = leaf.with_extensions(extensions);
        }
        let commit = craft(&mut scene.bob, |commit| {
            commit.leaf_node_parameters(leaf.build())
        });
        refused_by_both(
            &scene.relay,
            &scene.bob,
            &mut scene.cat,
            &commit,
            Violation::Leaf,
        );
    }
}

/// Credentials that do not belong to the leaf key: what Ann's root key has signed for another
/// device or for another network, and what somebody else has signed in her name.
fn false_credentials(leaf_key: &[u8]) -> [identity::Credential; 3] {
    let elsewhere = NetworkId::from_bytes([8; 32]);
    let sign = |root: u16, network| {
        identity::Credential::sign(&root_key(root, 0), network, account(ANN), leaf_key).unwrap()
    };
    let mut in_her_name = sign(DAN, NETWORK).encode().unwrap();
    let root_key = root_key(ANN, 0).public_key();
    in_her_name[16..][..root_key.as_bytes().len()].copy_from_slice(root_key.as_bytes());
    [
        sign_credential(&person(ANN), b"another leaf key"),
        sign(ANN, elsewhere),
        identity::Credential::decode(&in_her_name).unwrap(),
    ]
}

/// Nobody can bring a device into a group in the name of a person who has never accepted it, not
/// even a member and the relay together.
#[test]
fn a_leaf_needs_the_signature_of_the_root_key() {
    let mut scene = scene();
    let number_of_credentials = false_credentials(b"").len();
    for number in 0..number_of_credentials {
        // The roster lists the device, so the credential is the only thing that is wrong.
        let mut laptop = Phone::new(person(ANN), &scene.rosters);
        laptop.credential = false_credentials(laptop.client().leaf_key)[number].clone();
        assert_eq!(laptop.client().device(), laptop.device);
        let expected = Violation::Credential;

        let claimed = laptop.package();
        let refusal = (scene.relay.checker).key_package(&claimed.package.0, &laptop.device, NOW);
        assert_eq!(invalid(refusal), expected.to_string());
        let roster = scene.rosters.get(account(ANN)).unwrap();
        let checked = scene.bob.client().check_package(&claimed, &roster, NOW);
        assert_eq!(checked.unwrap_err().to_string(), expected.to_string());

        let package = read_key_package(&claimed.package.0);
        let commit = craft(&mut scene.bob, |commit| {
            commit.propose_adds([package.clone()])
        });
        refused_by_both(&scene.relay, &scene.bob, &mut scene.cat, &commit, expected);
        let commit = craft_join(&laptop, &scene.relay, good_leaf(), vec![]);
        refused_by_both(&scene.relay, &laptop, &mut scene.cat, &commit, expected);

        laptop.kit.restore(kit::Rows::default());
        let policy = direct(ANN, BOB);
        let created = laptop.client().create(CONVERSATION, &policy, NOW);
        assert_eq!(created.err(), Some(Error::Rule(expected)));
        let id = CONVERSATION.as_bytes();
        let (create, _) = craft_group(&laptop, id, context(policy.encode().unwrap()));
        let refusal = scene.relay.checker.create(&create, &laptop.device);
        assert_eq!(refusal.unwrap_err(), Refusal::Rule(expected));
    }
}

/// Key packages in forms that OpenMLS builds and reads, but section 6.1 does not permit.
fn odd_packages(phone: &Phone) -> Vec<KeyPackage> {
    let build = |capabilities, suite: Ciphersuite, extended: bool, odd_leaf: bool| {
        let extension = || {
            vec![Extension::Unknown(
                POLICY_EXTENSION,
                UnknownExtension(vec![]),
            )]
        };
        let mut builder = KeyPackage::builder()
            .leaf_node_capabilities(capabilities)
            .key_package_lifetime(Lifetime::init(NOW / 1_000 - 1, NOW / 1_000 + 1));
        if extended {
            builder = builder.key_package_extensions(Extensions::from_vec(extension()).unwrap());
        }
        if odd_leaf {
            builder = builder.leaf_node_extensions(Extensions::from_vec(extension()).unwrap());
        }
        builder
            .build(suite, &phone.kit, &phone.signer, credential(phone))
            .unwrap()
            .into_key_package()
    };
    vec![
        build(more_capabilities(), SUITE, false, false),
        build(capabilities(), SUITE, true, false),
        build(capabilities(), SUITE, false, true),
    ]
}

#[test]
fn an_added_leaf_has_the_permitted_form() {
    let mut scene = scene();
    let laptop = Phone::new(person(BOB), &scene.rosters);
    for package in odd_packages(&laptop) {
        let message = bytes(&MlsMessageOut::from(package.clone()));
        invalid(
            scene
                .relay
                .checker
                .key_package(&message, &laptop.device, NOW),
        );
        let commit = craft(&mut scene.bob, |commit| commit.propose_adds([package]));
        refused_by_both(
            &scene.relay,
            &scene.bob,
            &mut scene.cat,
            &commit,
            Violation::Leaf,
        );
    }
}

/// A key package of any suite whose leaf names only the permitted one. OpenMLS does not build this
/// for other suites, so the test writes it as RFC 9420 says.
fn handmade_package(suite: Ciphersuite) -> (Vec<u8>, Device) {
    let signer = SignatureKeyPair::new(suite.signature_algorithm()).unwrap();
    let signed = |label: &str, content: Vec<u8>| {
        let to_sign = SignContent::new(label, content.clone().into());
        let signature = signer.sign(&bytes(&to_sign)).unwrap();
        [content, vector(&signature)].concat()
    };
    let device = Device::new(person(ANN), signer.public());
    let credential = sign_credential(&device.principal, signer.public());
    let leaf = [
        vector(&checker_key(1)),
        vector(signer.public()),
        bytes(&show(&credential, signer.public()).credential),
        bytes(&capabilities()),
        // The leaf of a key package, with its lifetime and without extensions.
        vec![1],
        bytes(&Lifetime::init(NOW / 1_000 - 1, NOW / 1_000 + 1)),
        vec![0],
    ];
    let package = [
        // Version 1.0 and the suite.
        [1, u16::from(suite)].map(u16::to_be_bytes).concat(),
        vector(&checker_key(2)),
        signed("LeafNodeTBS", leaf.concat()),
        vec![0],
    ];
    // Version 1.0 and the wire format of a key package.
    let message = [vec![0, 1, 0, 5], signed("KeyPackageTBS", package.concat())];
    (message.concat(), device)
}

#[test]
fn a_key_package_has_the_permitted_form() {
    let rosters = Rosters::default();
    let ann = Phone::new(person(ANN), &rosters);
    let bob = Phone::new(person(BOB), &rosters);
    let checker = Checker::new(NETWORK).unwrap();
    let good = ann.package().package.0;
    let check = |package: &[u8], now| checker.key_package(package, &ann.device, now);

    // It expires 84 days after the start of its lifetime, which is one hour ago.
    let expiry = check(&good, NOW).unwrap();
    assert_eq!(expiry, NOW / 1_000 - 3_600 + 84 * 24 * 3_600);
    let start = NOW / 1_000 - 3_600;
    for (second, is_valid) in [
        (start - 1, false),
        (start, true),
        (expiry - 1, true),
        (expiry, false),
    ] {
        assert_eq!(check(&good, second * 1_000).is_ok(), is_valid, "{second}");
    }

    // Of another device, also if it is one of the same account.
    for owner in [bob.device, Phone::new(person(ANN), &rosters).device] {
        let refusal = checker.key_package(&good, &owner, NOW).unwrap_err();
        assert_eq!(refusal, Refusal::Sender);
        assert_eq!(refusal.answer(0, 0), Failure::Forbidden);
    }

    // Valid for too long.
    let build = |from: u64, until: u64| {
        let package = KeyPackage::builder()
            .leaf_node_capabilities(capabilities())
            .key_package_lifetime(Lifetime::init(from, until))
            .build(SUITE, &ann.kit, &ann.signer, credential(&ann))
            .unwrap();
        bytes(&MlsMessageOut::from(package.into_key_package()))
    };
    let days = |days: u64| start + days * 24 * 3_600;
    check(&build(start, days(84)), NOW).unwrap();
    invalid(check(&build(start, days(84) + 1), NOW));
    invalid(check(&build(0, u64::MAX), NOW));

    // With a public key that nobody can encrypt to: the one of the leaf, or the init key.
    let mut broken = checker_key(1);
    kit::break_key(&mut broken);
    for keys in [
        vec![Some(broken.clone()), None],
        vec![None, Some(broken.clone())],
    ] {
        *ann.kit.crypto.attack.keys.lock().unwrap() = keys;
        let reason = invalid(check(&ann.package().package.0, NOW));
        assert_eq!(reason, "a public key is unusable");
    }

    // Of another suite, which OpenMLS reads as well.
    let (package, owner) = handmade_package(SUITE);
    checker.key_package(&package, &owner, NOW).unwrap();
    let other = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
    let (package, owner) = handmade_package(other);
    let reason = invalid(checker.key_package(&package, &owner, NOW));
    assert_eq!(reason, "the key package is not in the permitted form");

    // Something else than a key package, and bytes that are missing or too many.
    invalid(check(&[], NOW));
    invalid(check(&good[..good.len() - 1], NOW));
    invalid(check(&[good.as_slice(), &[0]].concat(), NOW));
    let mut relay_side = Phone::new(person(ANN), &rosters);
    let relay = relay_side.create(&direct(ANN, BOB), &rosters);
    invalid(check(&relay.group.group_info, NOW));
}

/// A good public key that has nothing to do with any group.
fn checker_key(seed: u8) -> Vec<u8> {
    use openmls_traits::crypto::OpenMlsCrypto as _;
    Crypto::new(Backend::Libcrux)
        .derive_hpke_keypair(SUITE.hpke_config(), &[seed; 48])
        .unwrap()
        .public
}

#[test]
fn the_group_context_keeps_its_form() {
    let mut scene = scene();
    let same = edited(|_| {}).encode().unwrap();

    // OpenMLS does not let a policy in that the required capabilities do not name.
    let without = Extensions::from_vec(vec![policy_extension(same.clone())]).unwrap();
    let error = try_craft(&mut scene.ann, |commit| {
        commit.propose_group_context_extensions(without).unwrap()
    });
    println!("not built: {}", error.unwrap_err());

    let weaker = Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
        &[ExtensionType::Unknown(POLICY_EXTENSION)],
        &[],
        &[],
    ));
    let sender = Extension::ExternalSenders(vec![ExternalSender::new(
        scene.ann.client().leaf_key.into(),
        BasicCredential::new(b"dan".to_vec()).into(),
    )]);
    let good = Extension::RequiredCapabilities(required_capabilities());
    for extensions in [
        vec![weaker, policy_extension(same.clone())],
        vec![good.clone(), policy_extension(same), sender],
        vec![good],
        vec![],
    ] {
        let extensions = Extensions::from_vec(extensions).unwrap();
        let commit = craft_policy(&mut scene.ann, extensions);
        refused_by_both(
            &scene.relay,
            &scene.ann,
            &mut scene.cat,
            &commit,
            Violation::Context,
        );
    }
}

#[test]
fn additional_data_is_refused() {
    let mut scene = scene();
    let commit = craft(&mut scene.bob, |commit| commit.with_aad(b"hello".to_vec()));
    refused_by_both(
        &scene.relay,
        &scene.bob,
        &mut scene.cat,
        &commit,
        Violation::AuthenticatedData,
    );

    // The same in a message.
    scene.bob.discard();
    let group = scene.bob.group.as_mut().unwrap();
    group.set_aad(b"hello".to_vec());
    let message = group
        .create_message(&scene.bob.kit, &scene.bob.signer, b"text")
        .unwrap();
    let send = Send {
        conversation: CONVERSATION,
        message: bytes(&message),
    };
    invalid(message_epoch(&send));
    let read = scene.cat.read(&Event::Message(send.message)).unwrap();
    assert!(matches!(read, Read::Unreadable(Error::Mls(_))));
}

#[test]
fn a_commit_is_sent_by_its_author() {
    let mut scene = scene();
    let commit = scene.bob.prepare(Edit::default()).unwrap();
    for sender in [&scene.ann, &scene.cat] {
        let refusal = scene.relay.check(&sender.device, &commit).unwrap_err();
        assert_eq!(refusal, Refusal::Sender);
        assert_eq!(refusal.answer(1, 1), Failure::Forbidden);
    }
    let laptop = Phone::new(person(BOB), &scene.rosters);
    let (_, join) = laptop
        .client()
        .join(CONVERSATION, &scene.relay.group, 0)
        .unwrap();
    let refusal = scene.relay.check(&scene.bob.device, &join).unwrap_err();
    assert_eq!(refusal, Refusal::Sender);
    scene.relay.check(&laptop.device, &join).unwrap();
}

#[test]
fn a_commit_is_made_for_the_current_epoch() {
    let Scene {
        mut relay,
        mut ann,
        mut bob,
        ..
    } = scene();
    let early = relay.group.clone();
    let late = bob.prepare(Edit::default()).unwrap();
    ann.refresh(&mut relay);
    assert_eq!(commit_epoch(&late), Ok(1));
    let refusal = relay.check(&bob.device, &late).unwrap_err();
    assert_eq!(refusal, Refusal::Stale);
    assert_eq!(
        refusal.answer(relay.epoch, relay.head()),
        Failure::Stale { epoch: 2, head: 2 }
    );
    // Of a later epoch than the stored one.
    let next = ann.prepare(Edit::default()).unwrap();
    assert_eq!(commit_epoch(&next), Ok(2));
    let checker = &relay.checker;
    let refusal = checker.commit(&early, &next, &ann.device, NOW);
    assert_eq!(refusal.unwrap_err(), Refusal::Stale);
    // For another conversation.
    let elsewhere = Commit {
        conversation: ConversationId::from_bytes([2; 32]),
        ..next.clone()
    };
    invalid(relay.check(&ann.device, &elsewhere));
    invalid(commit_epoch(&elsewhere));
    relay.check(&ann.device, &next).unwrap();
}

/// The epoch of a commit is read without a check, but only from a commit.
#[test]
fn the_epoch_of_a_commit() {
    let mut scene = scene();
    let good = scene.bob.prepare(Edit::default()).unwrap();
    assert_eq!(commit_epoch(&good), Ok(1));
    let message = scene.cat.encrypt("hello").message;
    for commit in [
        good.commit[..good.commit.len() - 1].to_vec(),
        [good.commit.as_slice(), &[0]].concat(),
        good.group_info.clone(),
        message,
    ] {
        let wrong = Commit {
            commit,
            ..good.clone()
        };
        invalid(commit_epoch(&wrong));
        invalid(scene.relay.check(&scene.bob.device, &wrong));
    }
}

#[test]
fn a_damaged_group_is_frozen() {
    let mut scene = scene();
    let commit = scene.ann.prepare(Edit::default()).unwrap();
    let good = scene.relay.group.clone();
    let check = |stored: &GroupObject| {
        let checker = &scene.relay.checker;
        checker.commit(stored, &commit, &scene.ann.device, NOW)
    };
    check(&good).unwrap();
    let mut tree = good.clone();
    let middle = tree.ratchet_tree.len() / 2;
    tree.ratchet_tree[middle] ^= 1;
    let mut info = good.clone();
    info.group_info.pop();
    let mut empty = good;
    empty.ratchet_tree.clear();
    for damaged in [tree, info, empty] {
        let refusal = check(&damaged).unwrap_err();
        assert!(matches!(refusal, Refusal::Damaged(_)), "{refusal:?}");
        assert_eq!(refusal.answer(1, 1), Failure::Frozen);
    }
}

/// Where the epoch stands in an encoded group context: after the version and the suite with two
/// bytes each, and the group ID with 33. In an encrypted message it stands behind the version, the
/// wire format and the group ID, which is the same place.
const EPOCH: Range<usize> = 37..45;

/// A forgery with the group context of `group_info` after a change of its encoding.
fn changed_context(group_info: &[u8], change: impl FnOnce(&mut [u8])) -> Forgery {
    let mut context = bytes(read_group_info(group_info).group_context());
    change(&mut context);
    Forgery {
        context: Some(GroupContext::tls_deserialize_exact(context).unwrap()),
        ..Forgery::default()
    }
}

#[test]
fn the_group_information_has_to_match() {
    let Scene {
        relay,
        mut ann,
        mut bob,
        ..
    } = scene();
    let commit = craft(&mut bob, |commit| commit);
    let tag = relay.tag_after(&commit.commit);
    let forge = |forgery, tag, signer| {
        let group_info = forge_group_info(&commit.group_info, tag, forgery, signer);
        let forged = Commit {
            group_info,
            ..commit.clone()
        };
        relay.check(&bob.device, &forged)
    };
    // The honest one, forged again without a change, is fine.
    forge(Forgery::default(), &tag, &bob.signer).unwrap();
    // Signed by somebody else in the committer's name, and in their own name.
    invalid(forge(Forgery::default(), &tag, &ann.signer));
    let own_name = Forgery {
        signer_index: Some(ann.group().own_leaf_index()),
        ..Forgery::default()
    };
    invalid(forge(own_name, &tag, &ann.signer));
    // With another confirmation tag.
    let old_tag = bob.group().confirmation_tag().clone();
    invalid(forge(Forgery::default(), &old_tag, &bob.signer));
    // With another group context, although everything else is right: another epoch, another
    // transcript behind the hash of the tree, and another policy at the end.
    let length = bytes(read_group_info(&commit.group_info).group_context()).len();
    for position in [EPOCH.end - 1, EPOCH.end + 49 + 1, length - 1] {
        let forgery = changed_context(&commit.group_info, |context| context[position] ^= 1);
        assert_eq!(
            invalid(forge(forgery, &tag, &bob.signer)),
            "the group information does not match the commit"
        );
    }
    // Without the external key, and with an extension more.
    let bare = Forgery {
        bare: true,
        ..Forgery::default()
    };
    invalid(forge(bare, &tag, &bob.signer));
    let ballast = Forgery {
        ballast: true,
        ..Forgery::default()
    };
    invalid(forge(ballast, &tag, &bob.signer));
    // With an external key that is no key.
    let mut broken = checker_key(1);
    kit::break_key(&mut broken);
    let mut zero_point = checker_key(1);
    zero_point[1_184..].fill(0);
    for key in [vec![0; 32], broken, zero_point] {
        let forgery = Forgery {
            external_pub: Some(key),
            ..Forgery::default()
        };
        assert_eq!(
            invalid(forge(forgery, &tag, &bob.signer)),
            "a public key is unusable"
        );
    }
    // Of the epoch before, and of another commit of the same epoch.
    let other = craft(&mut ann, |commit| commit);
    for group_info in [relay.group.group_info.clone(), other.group_info] {
        let wrong = Commit {
            group_info,
            ..commit.clone()
        };
        invalid(relay.check(&bob.device, &wrong));
    }

    // With the ratchet tree inside.
    let (kit, signer) = (&bob.kit, &bob.signer);
    let group = bob.group.as_mut().unwrap();
    group.clear_pending_commit(kit.storage()).unwrap();
    let bundle = group
        .commit_builder()
        .load_psks(kit.storage())
        .unwrap()
        .create_group_info(true)
        .use_ratchet_tree_extension(true)
        .build(kit.rand(), kit.crypto(), signer, |_| true)
        .unwrap()
        .stage_commit(kit)
        .unwrap();
    invalid(relay.check(&bob.device, &request(bundle)));
}

#[test]
fn the_welcome_names_exactly_the_added_devices() {
    let Scene {
        rosters,
        relay,
        mut bob,
        ..
    } = scene();
    let packages = [0, 1].map(|_| {
        let phone = Phone::new(person(BOB), &rosters);
        read_key_package(&phone.package().package.0)
    });
    let one = craft(&mut bob, |commit| {
        commit.propose_adds([packages[0].clone()])
    });
    let two = craft(&mut bob, |commit| commit.propose_adds(packages.clone()));
    let none = craft(&mut bob, |commit| commit.force_self_update(true));
    for commit in [&one, &two, &none] {
        relay.check(&bob.device, commit).unwrap();
    }

    // A Welcome consists of the version, the wire format and the cipher suite with two bytes each,
    // the secrets for the devices and the encrypted group information.
    let (head, mut rest) = two.welcome.split_at(6);
    let secrets: Vec<u8> = VLBytes::tls_deserialize(&mut rest).unwrap().into();
    let (first, second) = secrets.split_at(secrets.len() / 2);
    let with_secrets = |secrets: Vec<u8>| [head, &bytes(&VLBytes::from(secrets)), rest].concat();
    let swapped = with_secrets([second, first].concat());
    let for_nobody = with_secrets(Vec::new());
    let mut other_suite = one.welcome.clone();
    other_suite[5] ^= 1;
    let twice = with_secrets([first, first].concat());
    let thrice = with_secrets([first, second, first].concat());

    let with_welcome = |commit: &Commit, welcome: Vec<u8>| {
        let changed = Commit {
            welcome,
            ..commit.clone()
        };
        relay.check(&bob.device, &changed)
    };
    // The order does not matter.
    with_welcome(&two, swapped).unwrap();
    for (commit, welcome) in [
        (&two, twice),
        (&two, thrice),
        (&two, one.welcome.clone()),
        (&two, for_nobody.clone()),
        (&one, two.welcome.clone()),
        (&one, Vec::new()),
        (&one, other_suite),
        (&none, one.welcome.clone()),
        (&none, for_nobody),
        (&one, one.group_info.clone()),
        (&one, [one.welcome.as_slice(), &[0]].concat()),
    ] {
        invalid(with_welcome(commit, welcome));
    }
}

#[test]
fn a_group_has_at_most_256_devices() {
    let rosters = Rosters::default();
    let everybody: Vec<_> = (0..18).map(person).collect();
    let mut ann = Phone::new(everybody[0], &rosters);
    let rules = policy(channel(&everybody, JoinRule::Invited));
    let mut relay = ann.create(&rules, &rosters);
    let mut reader = Phone::new(everybody[1], &rosters);
    ann.add(&mut relay, &mut [&mut reader]);
    // The others have up to 16 devices each.
    let packages: Vec<KeyPackage> = (0..255)
        .map(|number: u16| {
            let phone = Phone::new(everybody[2 + usize::from(number) / 16], &rosters);
            read_key_package(&phone.package().package.0)
        })
        .collect();
    let commit = craft(&mut ann, |commit| commit.propose_adds(packages.clone()));
    let refusal = relay.check(&ann.device, &commit).unwrap_err();
    assert_eq!(refusal, Refusal::Rule(Violation::TooManyDevices));
    assert_eq!(refusal.answer(1, 1), Failure::Limit);
    let error = reader.read(&Event::Commit(commit.commit)).unwrap_err();
    assert_eq!(error, Error::Rule(Violation::TooManyDevices));

    let commit = craft(&mut ann, |commit| {
        commit.propose_adds(packages[..254].to_vec())
    });
    relay.commit(&ann.device, &commit).unwrap();
    reader.sync(&relay);
    assert_eq!(reader.leaves().len(), 256);
    // Now the group is full. Another device sees that by itself, and the relay refuses it too.
    let late = Phone::new(everybody[17], &rosters);
    let refused = late.client().join(CONVERSATION, &relay.group, 0);
    assert_eq!(refused.err(), Some(Error::Rule(Violation::TooManyDevices)));
    late.kit.restore(kit::Rows::default());
    let commit = craft_join(&late, &relay, good_leaf(), vec![]);
    let refusal = relay.check(&late.device, &commit).unwrap_err();
    assert_eq!(refusal, Refusal::Rule(Violation::TooManyDevices));
    // Somebody who comes back does not need another place.
    reader.join(&mut relay).unwrap();
}

/// A new group without any check on the creator's side.
fn craft_group(
    phone: &Phone,
    id: &[u8],
    extensions: Extensions<GroupContext>,
) -> (Create, ConfirmationTag) {
    let group = MlsGroup::builder()
        .with_group_id(GroupId::from_slice(id))
        .ciphersuite(SUITE)
        .with_capabilities(capabilities())
        .with_group_context_extensions(extensions)
        .replace_old_group()
        .build(&phone.kit, &phone.signer, credential(phone))
        .unwrap();
    let info = group
        .export_group_info(phone.kit.crypto(), &phone.signer, false)
        .unwrap();
    let create = Create {
        group_info: bytes(&info),
        ratchet_tree: bytes(&group.export_ratchet_tree()),
    };
    (create, group.confirmation_tag().clone())
}

#[test]
fn a_new_group_has_the_permitted_form() {
    let rosters = Rosters::default();
    let ann = Phone::new(person(ANN), &rosters);
    let bob = Phone::new(person(BOB), &rosters);
    let checker = Checker::new(NETWORK).unwrap();
    let good = direct(ANN, BOB);
    let id = CONVERSATION.as_bytes().as_slice();
    let with_policy = |policy: &ConversationPolicy| {
        let (create, _) = craft_group(&ann, id, context(policy.encode().unwrap()));
        checker.create(&create, &ann.device)
    };
    let refused = |policy: &ConversationPolicy, expected| {
        let refusal = with_policy(policy).unwrap_err();
        assert_eq!(refusal, Refusal::Rule(expected));
        // The client refuses to create it.
        ann.kit.restore(kit::Rows::default());
        let created = ann.client().create(CONVERSATION, policy, NOW);
        assert_eq!(created.err(), Some(Error::Rule(expected)));
    };

    let created = with_policy(&good).unwrap();
    assert_eq!(created.conversation, CONVERSATION);
    assert_eq!(created.policy, good);
    // The relay has to ask about everybody whom the creator names besides itself.
    assert_eq!(created.newcomers, [account(BOB)]);
    let created = with_policy(&edited(|_| {})).unwrap();
    assert!(matches!(created.policy.kind, Kind::Channel(_)));
    assert_eq!(created.newcomers, [account(BOB), account(CAT)]);
    let alone = policy(channel(&[person(ANN)], JoinRule::Open));
    assert!(with_policy(&alone).unwrap().newcomers.is_empty());

    // Of two other people, and with the creator's older root key.
    refused(&direct(CAT, BOB), Violation::NotAdmitted);
    let older = ConversationPolicy::direct(NETWORK, renewed(ANN), person(BOB));
    refused(&older, Violation::NotAdmitted);
    // In another network.
    let elsewhere =
        ConversationPolicy::direct(NetworkId::from_bytes([8; 32]), person(ANN), person(BOB));
    refused(&elsewhere, Violation::Network);
    // A channel of which the creator is only a member, or a guest.
    let member = policy(channel(&[person(BOB), person(ANN)], JoinRule::Open));
    let guest = policy(channel(&[person(BOB)], JoinRule::Open));
    for policy in [member, guest] {
        let reason = invalid(with_policy(&policy));
        assert_eq!(reason, "the creator is not an admin of the channel");
    }

    // With a public key that nobody can encrypt to: the one of the leaf, or the external key.
    let mut broken = checker_key(1);
    kit::break_key(&mut broken);
    for keys in [
        vec![Some(broken.clone()), None],
        vec![None, Some(broken.clone())],
    ] {
        *ann.kit.crypto.attack.keys.lock().unwrap() = keys;
        assert_eq!(invalid(with_policy(&good)), "a public key is unusable");
        assert!(ann.kit.crypto.attack.keys.lock().unwrap().is_empty());
    }

    // Sent by somebody else.
    let (create, _) = craft_group(&ann, id, context(good.encode().unwrap()));
    checker.create(&create, &ann.device).unwrap();
    for sender in [bob.device, Phone::new(person(ANN), &rosters).device] {
        let refusal = checker.create(&create, &sender).unwrap_err();
        assert_eq!(refusal, Refusal::Sender);
    }
    // With an ID of another length.
    let encoded = || context(good.encode().unwrap());
    for id in [&[1; 31][..], &[1; 33], &[]] {
        let (create, _) = craft_group(&ann, id, encoded());
        invalid(checker.create(&create, &ann.device));
    }
    // Without a policy.
    let (create, _) = craft_group(&ann, id, Extensions::empty());
    let refusal = checker.create(&create, &ann.device).unwrap_err();
    assert_eq!(refusal, Refusal::Rule(Violation::Context));
    // With the tree of another group, without a tree, with the group information of another one.
    let (create, tag) = craft_group(&ann, id, encoded());
    let (other, _) = craft_group(&ann, id, encoded());
    for (group_info, ratchet_tree) in [
        (&create.group_info, &other.ratchet_tree),
        (&other.group_info, &create.ratchet_tree),
        (&create.group_info, &vec![0]),
        (&create.ratchet_tree, &create.group_info),
    ] {
        let mixed = Create {
            group_info: group_info.clone(),
            ratchet_tree: ratchet_tree.clone(),
        };
        invalid(checker.create(&mixed, &ann.device));
    }
    // With a public key that nobody can encrypt to, in the leaf and as the external key.
    let (broken, _) = ann.kit.cheat(
        |attack| &attack.garble_keys,
        || craft_group(&ann, id, encoded()),
    );
    assert_eq!(
        invalid(checker.create(&broken, &ann.device)),
        "a public key is unusable"
    );
    let forge = |forgery| {
        let forged = Create {
            group_info: forge_group_info(&create.group_info, &tag, forgery, &ann.signer),
            ratchet_tree: create.ratchet_tree.clone(),
        };
        invalid(checker.create(&forged, &ann.device))
    };
    for forgery in [
        Forgery {
            bare: true,
            ..Forgery::default()
        },
        Forgery {
            ballast: true,
            ..Forgery::default()
        },
        Forgery {
            external_pub: Some(vec![0xFF; 1_216]),
            ..Forgery::default()
        },
    ] {
        forge(forgery);
    }
    // Of another suite, which OpenMLS reads as well.
    let other = Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519;
    let forgery = changed_context(&create.group_info, |context| {
        context[2..4].copy_from_slice(&u16::from(other).to_be_bytes());
    });
    assert_eq!(forge(forgery), "not a group information of this suite");
}

/// A group that is not new.
#[test]
fn a_new_group_has_one_leaf_and_no_history() {
    let Scene {
        mut relay,
        mut ann,
        bob,
        cat,
        ..
    } = scene();
    let create = |relay: &Relay| Create {
        group_info: relay.group.group_info.clone(),
        ratchet_tree: relay.group.ratchet_tree.clone(),
    };
    invalid(relay.checker.create(&create(&relay), &ann.device));
    // Three leaves, and the claim that the group is new.
    let forgery = changed_context(&relay.group.group_info, |context| context[EPOCH].fill(0));
    let tag = ann.group().confirmation_tag();
    let claimed = Create {
        group_info: forge_group_info(&relay.group.group_info, tag, forgery, &ann.signer),
        ..create(&relay)
    };
    let reason = invalid(relay.checker.create(&claimed, &ann.device));
    assert_eq!(reason, "a new group has one leaf and is at epoch 0");

    // One leaf, but not at epoch 0.
    relay.unlink(&bob.device);
    relay.unlink(&cat.device);
    ann.remove(&mut relay, &[bob.device, cat.device]);
    assert_eq!(ann.leaves().len(), 1);
    invalid(relay.checker.create(&create(&relay), &ann.device));
}

/// What a client checks when a relay hands it a group, whether it joins by itself or with a
/// Welcome.
#[test]
fn a_client_does_not_enter_a_bad_group() {
    fn client(phone: &Phone, network: NetworkId) -> Client<'_, Kit, SignatureKeyPair> {
        Client {
            network,
            ..phone.client()
        }
    }
    let Scene {
        rosters,
        mut relay,
        mut bob,
        ..
    } = scene();
    let join = |phone: &Phone, relay: &Relay, network| {
        let result = client(phone, network).join(CONVERSATION, &relay.group, 0);
        result.err()
    };
    // Bob adds the devices, and one of them enters.
    let mut enter = |phones: &[&Phone], relay: &mut Relay, network| {
        let packages: Vec<_> = phones
            .iter()
            .map(|phone| read_key_package(&phone.package().package.0))
            .collect();
        bob.sync(relay);
        let commit = craft(&mut bob, |commit| commit.propose_adds(packages));
        relay.commit_naively(&commit).unwrap();
        let welcome = WelcomeObject {
            sequence: relay.head(),
            welcome: commit.welcome,
            ratchet_tree: relay.group.ratchet_tree.clone(),
        };
        let result = client(phones[0], network).enter(CONVERSATION, &welcome, &[], 0);
        result.err()
    };

    let elsewhere = NetworkId::from_bytes([8; 32]);
    let error = Some(Error::Rule(Violation::Network));
    let [laptop, tablet, watch] = [CAT; 3].map(|cat| Phone::new(person(cat), &rosters));
    assert_eq!(join(&laptop, &relay, NETWORK), None);
    assert_eq!(join(&laptop, &relay, elsewhere), error);
    assert_eq!(enter(&[&laptop], &mut relay, NETWORK), None);
    assert_eq!(enter(&[&tablet], &mut relay, elsewhere), error);

    // The relay lets a stranger in.
    let dan = Phone::new(person(DAN), &rosters);
    let error = Some(Error::Rule(Violation::NotAdmitted));
    assert_eq!(enter(&[&watch, &dan], &mut relay, NETWORK), error);
    assert_eq!(join(&watch, &relay, NETWORK), error);
}

/// A member and the relay show a newcomer a group with a device of theirs that claims to be Ann's.
#[test]
fn a_client_does_not_enter_a_group_with_a_false_device() {
    for number in 0..false_credentials(b"").len() {
        let Scene {
            rosters,
            mut relay,
            mut bob,
            ..
        } = scene();
        let mut laptop = Phone::new(person(ANN), &rosters);
        laptop.credential = false_credentials(laptop.client().leaf_key)[number].clone();
        let new = Phone::new(person(CAT), &rosters);
        let packages = [&laptop, &new].map(|phone| read_key_package(&phone.package().package.0));
        let commit = craft(&mut bob, |commit| commit.propose_adds(packages));
        relay.commit_naively(&commit).unwrap();
        let welcome = WelcomeObject {
            sequence: relay.head(),
            welcome: commit.welcome,
            ratchet_tree: relay.group.ratchet_tree.clone(),
        };
        let expected = Some(Error::Rule(Violation::Credential));
        let preview = new.client().preview(CONVERSATION, &relay.group);
        assert_eq!(preview.err(), expected);
        let joined = new.client().join(CONVERSATION, &relay.group, 0);
        assert_eq!(joined.err(), expected);
        let entered = new.client().enter(CONVERSATION, &welcome, &[], 0);
        assert_eq!(entered.err(), expected);
    }
}

/// The relay reads the epoch of a message and checks its form. The rest is encrypted.
#[test]
fn the_outside_of_a_message() {
    let Scene {
        relay,
        mut ann,
        mut bob,
        ..
    } = scene();
    let message = bob.encrypt("hello");
    assert_eq!(message_epoch(&message), Ok(1));
    let with = |message: Vec<u8>| Send {
        conversation: CONVERSATION,
        message,
    };
    let elsewhere = Send {
        conversation: ConversationId::from_bytes([2; 32]),
        ..message.clone()
    };
    invalid(message_epoch(&elsewhere));
    invalid(message_epoch(&with(message.message[..100].to_vec())));
    invalid(message_epoch(&with(
        [message.message.as_slice(), &[0]].concat(),
    )));
    let commit = ann.prepare(Edit::default()).unwrap();
    invalid(message_epoch(&with(commit.commit)));
    invalid(message_epoch(&with(relay.group.group_info.clone())));

    // The version, the wire format and the group ID; the epoch; the content type, the length of the
    // additional data and that of the encrypted sender; the encrypted sender; the length of the
    // ciphertext; the ciphertext. The relay notices every change of what it can read.
    for (position, expected) in [
        (0..37, None),
        (EPOCH, Some(1)),
        (45..48, None),
        (48..76, Some(1)),
        (76..78, None),
        (78..message.message.len(), Some(1)),
    ]
    .into_iter()
    .flat_map(|(range, expected)| range.map(move |position| (position, expected)))
    {
        let mut changed = message.clone();
        changed.message[position] ^= 1;
        match (message_epoch(&changed), expected) {
            (Ok(epoch), Some(right)) => assert_eq!(epoch == right, !EPOCH.contains(&position)),
            (Err(Refusal::Invalid(_)), None) => {}
            (result, _) => panic!("byte {position}: {result:?}"),
        }
    }

    // An encrypted commit, padded like a message.
    let mut secret = Phone::new(person(ANN), &Rosters::default());
    secret.kit = Kit::new(Backend::Libcrux);
    let mut group = MlsGroup::builder()
        .with_group_id(GroupId::from_slice(CONVERSATION.as_bytes()))
        .ciphersuite(SUITE)
        .with_wire_format_policy(openmls::prelude::PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(256)
        .build(&secret.kit, &secret.signer, credential(&secret))
        .unwrap();
    let bundle = group
        .self_update(&secret.kit, &secret.signer, LeafNodeParameters::default())
        .unwrap();
    let reason = invalid(message_epoch(&with(bytes(&bundle.into_commit()))));
    assert_eq!(reason, "not a message of this conversation");
}

/// The ciphertext has a multiple of 256 bytes, or its length would give away that of the text. The
/// relay refuses others, and so does a client.
#[test]
fn a_message_without_padding_is_refused() {
    // Before the ciphertext: version, wire format, group ID, epoch, content type, no additional
    // data, the encrypted sender. The ciphertext starts with a length of two bytes.
    const HEADER_BYTES: usize = 2 + 2 + 33 + 8 + 1 + 1 + 29;
    let mut scene = scene();
    let mut results = Vec::new();
    for padding in [0, 1, 100, 255, 256, 257, 512] {
        let config = MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(padding)
            .build();
        let group = scene.bob.group.as_mut().unwrap();
        group
            .set_configuration(scene.bob.kit.storage(), &config)
            .unwrap();
        let send = scene.bob.encrypt("hello");
        let length = send.message.len() - HEADER_BYTES - 2;
        assert_eq!(length % padding.max(1), 0);
        let is_padded = length.is_multiple_of(256);
        results.push((padding, is_padded));

        let read = scene.cat.read(&Event::Message(send.message.clone()));
        if is_padded {
            assert_eq!(message_epoch(&send), Ok(1));
            assert!(matches!(read, Ok(Read::Text(..))), "{read:?}");
        } else {
            invalid(message_epoch(&send));
            assert!(
                matches!(read, Ok(Read::Unreadable(Error::Mls(_)))),
                "{read:?}"
            );
        }

        // Nothing at all is not padded either.
        let nothing = [&send.message[..HEADER_BYTES], &[0]].concat();
        invalid(message_epoch(&Send {
            message: nothing,
            ..send
        }));
    }
    let expected = [
        (0, false),
        (1, false),
        (100, false),
        (255, false),
        (256, true),
        (257, false),
        (512, true),
    ];
    assert_eq!(results, expected);
}

/// Every bit of a commit and of the group information counts. The relay cannot check one thing:
/// the membership tag at the end of the commit, for which it would need the secrets of the group.
#[test]
fn a_changed_bit_is_noticed() {
    const TAG_BYTES: usize = 48;
    let mut scene = scene();
    let good = scene.bob.prepare(Edit::default()).unwrap();
    let mut dice = Dice(1);
    let mut positions = |length: usize| -> Vec<usize> {
        // The start, where the headers are, and samples of the rest.
        let samples = (0..60).map(|_| dice.roll(length));
        (0..60).chain(samples).collect()
    };
    for position in positions(good.commit.len() - TAG_BYTES) {
        let mut changed = good.clone();
        changed.commit[position] ^= 1;
        assert!(
            scene.relay.check(&scene.bob.device, &changed).is_err(),
            "byte {position} of the commit"
        );
    }
    for position in positions(good.group_info.len()) {
        let mut changed = good.clone();
        changed.group_info[position] ^= 1;
        assert!(
            scene.relay.check(&scene.bob.device, &changed).is_err(),
            "byte {position} of the group information"
        );
    }
    let rows = scene.cat.kit.snapshot();
    for position in (positions(good.commit.len()).into_iter())
        .chain(good.commit.len() - TAG_BYTES..good.commit.len())
    {
        let mut changed = good.commit.clone();
        changed[position] ^= 1;
        assert!(
            scene.cat.read(&Event::Commit(changed)).is_err(),
            "byte {position} of the commit"
        );
    }
    assert!(scene.cat.kit.snapshot() == rows);

    // The same with a message. The device skips it, and the honest one stays readable.
    let message = scene.bob.encrypt("hello").message;
    for position in positions(message.len()) {
        let mut changed = message.clone();
        changed[position] ^= 1;
        let (client, group) = scene.cat.both();
        assert!(
            client.read_message(group, &changed).is_err(),
            "byte {position} of the message"
        );
    }
    let (client, group) = scene.cat.both();
    client.read_message(group, &message).unwrap();
}

/// The checks run on many threads of a relay at once.
#[test]
fn a_checker_can_be_shared() {
    fn shared<T: std::marker::Send + Sync>() {}
    shared::<Checker>();
    shared::<check::NewEpoch>();
    shared::<Refusal>();
}

/// Which device a commit or a key package comes from is compared as a whole.
#[test]
fn a_device_is_its_principal_and_its_key() {
    let one = Device::new(person(ANN), b"key");
    assert_eq!(one, Device::new(person(ANN), b"key"));
    assert_ne!(one, Device::new(person(ANN), b"kez"));
    assert_ne!(one, Device::new(renewed(ANN), b"key"));
    assert_ne!(one, Device::new(person(BOB), b"key"));
}
