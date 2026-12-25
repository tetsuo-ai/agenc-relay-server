//! What the document forbids, the relay and both clients refuse for the same reason.

use agenc_relay_conversations::check::message_epoch;
use agenc_relay_conversations::identity::{ConversationId, Roster};
use agenc_relay_conversations::message::Comparison;
use agenc_relay_conversations::policy::{ConversationPolicy, JoinRule};
use agenc_relay_conversations::service::{
    Claimed, Commit, Create, Event, Failure, GroupObject, Package, Send,
};
use agenc_relay_interop::Violation::{
    Committer, Credential, Form, Members, OtherDevice, Policy, Proposals,
};
use agenc_relay_interop::provider::{SUITE, Suite};
use agenc_relay_interop::{Error, Plan, Violation};
use agenc_relay_testkit::chats::{Dice, Heard, open_channel};
use agenc_relay_types::NetworkId;
use mls_rs::extension::ExtensionType;
use mls_rs::extension::built_in::{ExternalSendersExt, RequiredCapabilitiesExt};
use mls_rs::identity::SigningIdentity;
use mls_rs::psk::ExternalPskId;
use mls_rs::{CipherSuiteProvider as _, Extension, ExtensionList, ProtocolVersion};

use crate::cheater::Trick::{
    EncryptedCommits, ForeignCredential, LongLifetime, MoreCapabilities, Nothing, Padding,
    UnreadableCredential,
};
use crate::cheater::{Cheater, POLICY, SHARED_KEY, extensions, identity};
use crate::town::{LIBRARIES, NETWORK, TestResult, Town};
use crate::trap::{
    ANN, BOB, CHEATER, DAN, EVE, NOW, Trap, assert_refused, channel, person, principal, verdict,
    verdict_of_relay,
};

/// Every client understands this extension, but no leaf and no key package may have it.
fn an_extension() -> ExtensionList {
    vec![Extension::new(POLICY, Vec::new())].into()
}

fn shared_key() -> ExternalPskId {
    ExternalPskId::new(SHARED_KEY.to_vec())
}

/// Group contexts that no conversation of this network has.
fn wrong_contexts() -> TestResult<[(&'static str, Violation, ExtensionList); 5]> {
    let good = || channel(CHEATER, |_| ());
    let network = NetworkId::from_bytes([8; 32]);
    let foreign =
        ConversationPolicy::channel(network, open_channel("#trap", &[principal(CHEATER)]));
    let mut garbage = good()?;
    garbage.set(Extension::new(POLICY, vec![1, 2, 3]));
    let mut more = good()?;
    more.set_from(ExternalSendersExt::new(Vec::new()))?;
    let mut fewer = good()?;
    fewer.remove(ExtensionType::REQUIRED_CAPABILITIES);
    let mut other = good()?;
    other.set_from(RequiredCapabilitiesExt::new(vec![POLICY], vec![], vec![]))?;
    Ok([
        ("another network", Policy, extensions(&foreign)?),
        ("no policy", Policy, garbage),
        ("one more extension", Form, more),
        ("no required capabilities", Form, fewer),
        ("other required capabilities", Form, other),
    ])
}

#[test]
fn a_commit_has_only_the_proposals_of_rule_1() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    trap.refuse("a shared key", Proposals, |commit| {
        commit.add_external_psk(shared_key())
    })?;
    trap.refuse("a key of an earlier epoch", Proposals, |commit| {
        commit.add_resumption_psk(1)
    })?;
    trap.refuse("the end of the group", Proposals, |commit| {
        commit.reinit(None, ProtocolVersion::MLS_10, SUITE, ExtensionList::new())
    })?;
    trap.assert_undisturbed()
}

#[test]
fn a_commit_changes_the_policy_only_as_far_as_rules_2_and_3_allow() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let direct = ConversationPolicy::direct(NETWORK, principal(ANN), principal(BOB));
    let renamed = channel(CHEATER, |channel| channel.name = "#other".to_owned())?;
    let closed = channel(CHEATER, |channel| channel.join = JoinRule::Invited)?;
    let banned = channel(CHEATER, |channel| {
        channel.banned = vec![principal(ANN).account]
    })?;
    let contexts = [
        ("another name", Policy, renamed),
        ("another kind", Policy, extensions(&direct)?),
        ("members who are not named", Members, closed),
        ("a member who is banned", Members, banned),
    ];
    for (name, rule, context) in contexts.into_iter().chain(wrong_contexts()?) {
        trap.refuse(name, rule, |commit| commit.set_group_context_ext(context))?;
    }
    trap.assert_undisturbed()
}

#[test]
fn only_an_admin_changes_the_policy() -> TestResult {
    let mut trap = Trap::new(ANN, Nothing)?;
    let other = channel(ANN, |channel| channel.topic = "mine".to_owned())?;
    trap.refuse("a topic of a member", Policy, |commit| {
        commit.set_group_context_ext(other)
    })?;
    // To set it to what it is changes nothing.
    let same = channel(ANN, |_| ())?;
    let commit = trap.commit(|commit| commit.set_group_context_ext(same))?;
    let author = trap.cheater.device;
    assert_eq!(trap.judge(&commit, &author), [Ok(()); 3]);
    Ok(())
}

#[test]
fn a_committer_keeps_its_identity() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let own = trap.cheater.client.signing_identity()?.0.clone();
    let own_secret = trap.cheater.secret.clone();
    let (other_secret, other_key) = Suite.signature_key_generate()?;
    let new = identity(&person(CHEATER), &other_key)?;
    // The root key signs the same leaf key once more. The signature is another one.
    let again = identity(&person(CHEATER), &own.signature_key)?;
    let unsigned = SigningIdentity::new(own.credential, other_key);
    for (name, secret, identity) in [
        ("another key", &other_secret, new),
        (
            "another key with the old credential",
            &other_secret,
            unsigned,
        ),
        ("another credential", &own_secret, again),
    ] {
        let secret = secret.clone();
        trap.refuse(name, Committer, |commit| {
            Ok(commit.set_new_signing_identity(secret, identity))
        })?;
    }
    trap.assert_undisturbed()
}

#[test]
fn a_commit_has_the_form_of_section_6_1() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    trap.refuse("additional data", Form, |commit| {
        Ok(commit.authenticated_data(vec![1]))
    })?;
    trap.refuse("an extension in the leaf", Form, |commit| {
        Ok(commit.set_leaf_node_extensions(an_extension()))
    })?;
    trap.assert_undisturbed()?;
    let mut trap = Trap::new(CHEATER, EncryptedCommits)?;
    trap.refuse("an encrypted commit", Form, |commit| Ok(commit))
}

#[test]
fn a_device_is_added_only_in_the_right_form() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let none = ExtensionList::new;
    for (name, rule, owner, trick, package) in [
        ("somebody banned", Members, EVE, Nothing, none()),
        ("more capabilities", Form, DAN, MoreCapabilities, none()),
        ("an extension", Form, DAN, Nothing, an_extension()),
        (
            "an unreadable credential",
            Form,
            DAN,
            UnreadableCredential,
            none(),
        ),
        (
            "a foreign credential",
            Credential,
            DAN,
            ForeignCredential,
            none(),
        ),
    ] {
        let package = Cheater::new(&person(owner), trick)?.package(package, NOW)?;
        trap.refuse(name, rule, |commit| commit.add_member(package))?;
    }
    trap.assert_undisturbed()
}

/// The relay checks a key package before it stores it, and a client before it adds the device.
#[test]
fn a_key_package_that_is_not_in_order_is_neither_stored_nor_used() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let mut dan = person(DAN);
    let none = ExtensionList::new;
    let yesterday = NOW - 24 * 60 * 60 * 1_000;
    for (name, trick, extensions, made) in [
        ("more capabilities", MoreCapabilities, none(), NOW),
        ("an extension", Nothing, an_extension(), NOW),
        (
            "an unreadable credential",
            UnreadableCredential,
            none(),
            NOW,
        ),
        ("a foreign credential", ForeignCredential, none(), NOW),
        ("a long lifetime", LongLifetime, none(), NOW),
        ("a long lifetime of old", LongLifetime, none(), yesterday),
    ] {
        let device = Cheater::new(&dan, trick)?;
        let package = claimed(&device, extensions, made)?;
        let roster = dan.sign_entries(vec![device.entry()], NOW);
        let taken = trap.takes(&package, &device.device, &roster);
        assert_eq!(taken, [false; 3], "{name}");
    }

    let one = Cheater::new(&dan, Nothing)?;
    let other = Cheater::new(&dan, Nothing)?;
    let both = dan.sign_entries(vec![one.entry(), other.entry()], NOW);
    let good = claimed(&one, none(), NOW)?;
    assert_eq!(trap.takes(&good, &one.device, &both), [true; 3]);
    let of_another = Claimed {
        device: other.device.id(),
        ..good.clone()
    };
    assert_eq!(trap.takes(&of_another, &other.device, &both), [false; 3]);
    // The relay looks at the roster when the device logs in.
    let without = dan.sign_entries(vec![other.entry()], NOW);
    let taken = trap.takes(&good, &one.device, &without);
    assert_eq!(taken, [true, false, false]);
    trap.assert_undisturbed()
}

/// So the commit always fits into one request (section 10.3).
#[test]
fn a_client_adds_at_most_16_devices_with_one_commit() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    // An account has at most 16 devices.
    let (many, their_roster) = devices_of(DAN, 16)?;
    let (one, its_roster) = devices_of(CHEATER, 1)?;
    let mut plan = Plan {
        add: many.iter().map(|device| (device, &their_roster)).collect(),
        ..Plan::default()
    };
    for victim in &mut trap.victims {
        victim.commit(trap.id, &plan, NOW)?;
        victim.discard(trap.id);
    }
    plan.add.push((&one[0], &its_roster));
    for victim in &mut trap.victims {
        assert!(victim.commit(trap.id, &plan, NOW).is_err());
    }
    trap.assert_undisturbed()
}

/// The key packages of new devices, and the roster that lists them.
fn devices_of(owner: u8, count: usize) -> TestResult<(Vec<Claimed>, Roster)> {
    let mut owner = person(owner);
    let mut packages = Vec::new();
    let mut entries = Vec::new();
    for _ in 0..count {
        let device = Cheater::new(&owner, Nothing)?;
        packages.push(claimed(&device, ExtensionList::new(), NOW)?);
        entries.push(device.entry());
    }
    Ok((packages, owner.sign_entries(entries, NOW)))
}

/// A key package that was made at a time, as the relay hands it out.
fn claimed(owner: &Cheater, extensions: ExtensionList, made: u64) -> TestResult<Claimed> {
    Ok(Claimed {
        device: owner.device.id(),
        package: Package(owner.package(extensions, made)?.to_bytes()?),
    })
}

#[test]
fn a_device_joins_by_itself_only_in_the_right_form() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let dan = Cheater::new(&person(DAN), Nothing)?;
    trap.refuse_to_join("a shared key", Proposals, &dan, |commit| {
        commit.with_external_psk(shared_key())
    })?;
    trap.refuse_to_join("additional data", Form, &dan, |commit| {
        commit.with_authenticated_data(vec![1])
    })?;
    trap.refuse_to_join("an extension in the leaf", Form, &dan, |commit| {
        commit.with_leaf_node_extensions(an_extension())
    })?;
    for (name, rule, owner, trick) in [
        ("somebody banned", Members, EVE, Nothing),
        ("more capabilities", Form, DAN, MoreCapabilities),
        ("an unreadable credential", Form, DAN, UnreadableCredential),
        ("a foreign credential", Credential, DAN, ForeignCredential),
    ] {
        let newcomer = Cheater::new(&person(owner), trick)?;
        trap.refuse_to_join(name, rule, &newcomer, |commit| commit)?;
    }
    trap.assert_undisturbed()
}

/// Also if the leaf belongs to another device of the same person.
#[test]
fn a_device_that_joins_by_itself_removes_no_other() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    for owner in [CHEATER, ANN, BOB, DAN] {
        let newcomer = Cheater::new(&person(owner), Nothing)?;
        for leaf in 0..3 {
            let name = format!("{owner} removes the leaf {leaf}");
            trap.refuse_to_join(&name, OtherDevice, &newcomer, |commit| {
                commit.with_removal(leaf)
            })?;
        }
    }
    trap.assert_undisturbed()
}

#[test]
fn a_group_in_a_wrong_form_is_neither_created_nor_entered() -> TestResult {
    let good = || channel(CHEATER, |_| ());
    let strangers = channel(ANN, |channel| {
        channel.banned = vec![principal(CHEATER).account]
    })?;
    let leaves = [
        ("more capabilities", Form, MoreCapabilities, good()?),
        (
            "an unreadable credential",
            Form,
            UnreadableCredential,
            good()?,
        ),
        (
            "a foreign credential",
            Credential,
            ForeignCredential,
            good()?,
        ),
        ("somebody banned", Members, Nothing, strangers),
    ];
    let contexts = wrong_contexts()?;
    let contexts = contexts.map(|(name, rule, context)| (name, rule, Nothing, context));
    for (name, rule, trick, context) in leaves.into_iter().chain(contexts) {
        let cheater = Cheater::new(&person(CHEATER), trick)?;
        let mut trap = Trap::with_group(cheater, context)?;
        let (id, object) = (trap.id, trap.object.clone());
        let create = Create {
            group_info: object.group_info.clone(),
            ratchet_tree: object.ratchet_tree.clone(),
        };
        let created = trap.checker.create(&create, &trap.cheater.device);
        let created = verdict_of_relay(created);
        let [usual, second] = trap.victims.each_mut();
        let joined = [
            verdict(usual.join(id, &object)),
            verdict(second.join(id, &object)),
        ];
        assert_refused(name, rule, [created, joined[0], joined[1]]);

        let welcome = trap.add_victims()?;
        let [usual, second] = trap.victims.each_mut();
        let entered = [
            verdict(usual.enter(id, &welcome)),
            verdict(second.enter(id, &welcome)),
        ];
        assert_refused(name, rule, [created, entered[0], entered[1]]);
    }
    Ok(())
}

/// The relay could show a device an old group, or the group of another conversation.
#[test]
fn a_device_goes_neither_back_nor_into_another_group() -> TestResult {
    let cheater = Cheater::new(&person(CHEATER), Nothing)?;
    let context = channel(CHEATER, |_| ())?;
    let mut trap = Trap::with_group(cheater, context)?;
    let old = trap.object.clone();
    let welcome = trap.add_victims()?;
    for victim in &mut trap.victims {
        assert_wrong_group(victim.join(ConversationId::generate()?, &trap.object));
        victim.enter(trap.id, &welcome)?;
        assert_wrong_group(victim.enter(trap.id, &welcome));
        assert_wrong_group(victim.join(trap.id, &old));
    }
    Ok(())
}

fn assert_wrong_group<T>(result: Result<T, Error>) {
    let error = result.err();
    assert!(matches!(error, Some(Error::WrongGroup)), "{error:?}");
}

/// MLS itself does not allow these.
#[test]
fn a_commit_that_does_not_belong_here_is_refused() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let old = trap.commit(|commit| Ok(commit))?;
    trap.assert_undisturbed()?;
    let mut other = Trap::new(CHEATER, Nothing)?;
    other.assert_undisturbed()?;
    let foreign = other.commit(|commit| Ok(commit))?;
    trap.group.propose_remove(1, Vec::new())?;
    let reference = trap.commit(|commit| Ok(commit))?;
    trap.group.clear_proposal_cache();
    let (message, _) = trap.message()?;

    let author = trap.cheater.device;
    for (name, bytes) in [
        ("an old epoch", old.commit),
        ("another group", foreign.commit),
        ("a proposal somewhere else", reference.commit),
        ("a message", message),
    ] {
        let commit = Commit {
            commit: bytes,
            ..trap.commit(|commit| Ok(commit))?
        };
        for verdict in trap.judge(&commit, &author) {
            assert!(verdict.is_err(), "{name}");
        }
    }
    trap.assert_undisturbed()
}

#[test]
fn a_message_that_does_not_belong_here_is_skipped() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let (old, letters) = trap.message()?;
    trap.assert_undisturbed()?;
    let foreign = Trap::new(CHEATER, Nothing)?.message()?.0;
    let known = trap.assert_heard()?;
    let text = trap.text(letters)?;

    // Whether the relay takes it for a message of this conversation.
    for (name, message, is_taken) in [
        ("an old epoch", old, true),
        ("another conversation", foreign, false),
        ("additional data", trap.encrypt(&text, vec![1])?, false),
        (
            "no padding",
            trap.encrypt(&trap.text(letters + 1)?, vec![])?,
            false,
        ),
        (
            "half of the padding",
            trap.encrypt(&trap.text(letters + 128)?, vec![])?,
            false,
        ),
        ("a commit", trap.commit(|commit| Ok(commit))?.commit, false),
        (
            "no content",
            trap.encrypt(&vec![0; text.len()], vec![])?,
            true,
        ),
        ("the same message again", known, true),
    ] {
        let send = Send {
            conversation: trap.id,
            message: message.clone(),
        };
        assert_eq!(message_epoch(&send).is_ok(), is_taken, "{name}");
        for heard in trap.read(&Event::Message(message)) {
            assert_eq!(heard?, Heard::Unreadable, "{name}");
        }
    }
    trap.assert_heard()?;
    trap.assert_undisturbed()
}

/// The relay does not see which bytes these are.
#[test]
fn a_message_is_padded_with_zeros() -> TestResult {
    for byte in [0, 1] {
        let mut trap = Trap::new(CHEATER, Padding(byte))?;
        let message = trap.encrypt(&trap.text(1)?, Vec::new())?;
        let send = Send {
            conversation: trap.id,
            message: message.clone(),
        };
        assert!(message_epoch(&send).is_ok(), "{byte}");
        let text = Heard::Text(trap.cheater.device, "a".to_owned(), Comparison::Same);
        let expected = if byte == 0 { text } else { Heard::Unreadable };
        for heard in trap.read(&Event::Message(message)) {
            assert_eq!(heard?, expected, "{byte}");
        }
    }
    Ok(())
}

/// MLS may encrypt them too, and both libraries would follow them.
#[test]
fn an_encrypted_commit_or_proposal_is_no_message() -> TestResult {
    let mut trap = Trap::new(CHEATER, EncryptedCommits)?;
    let commit = trap.commit(|commit| Ok(commit))?.commit;
    let proposal = trap.group.clone().propose_remove(1, Vec::new())?;
    for (name, message) in [("a commit", commit), ("a proposal", proposal.to_bytes()?)] {
        let send = Send {
            conversation: trap.id,
            message: message.clone(),
        };
        assert!(message_epoch(&send).is_err(), "{name}");
        for heard in trap.read(&Event::Message(message)) {
            assert_eq!(heard?, Heard::Unreadable, "{name}");
        }
        trap.assert_heard()?;
        // Who knows of a proposal has to commit it before writing anything.
        for victim in &mut trap.victims {
            victim.say(trap.id, "Hello", NOW)?;
        }
    }
    Ok(())
}

/// Only the relay knows, when a commit arrives, who is certified and who has left.
#[test]
fn a_removal_without_a_reason_is_refused_by_the_relay_alone() -> TestResult {
    for remover in LIBRARIES {
        let mut town = Town::with_devices(&[remover, LIBRARIES[0], LIBRARIES[1], LIBRARIES[0]])?;
        let policy = open_channel("#talk", &[town.principal(1)]);
        let id = town.create(1, &ConversationPolicy::channel(NETWORK, policy))?;
        for device in [0, 2, 3] {
            town.join(device, id)?;
        }
        town.talk(id)?;
        let plan = Plan {
            remove: vec![town.device(3)],
            ..Plan::default()
        };
        let now = town.relay.now;
        let commit = town.party(0).commit(id, &plan, now)?;
        let answer = town.ask(0, &commit)?;
        assert!(matches!(answer, Err(Failure::Invalid { .. })), "{answer:?}");

        // If it is in the log all the same, the clients follow it.
        town.relay.append(id, Event::Commit(commit.commit), &[]);
        for device in 0..3 {
            assert_eq!(town.catch_up(device, id)?, [Heard::Changed]);
            assert!(!town.party(device).devices(id).contains(&plan.remove[0]));
        }
        assert_eq!(town.catch_up(3, id)?, [Heard::Removed]);
    }
    Ok(())
}

/// Signatures, hashes and authentication tags cover every byte of them.
#[test]
fn a_changed_byte_is_noticed_in_a_commit_and_in_a_group() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let mut dice = Dice(1);
    let commit = trap.commit(|commit| Ok(commit))?.commit;
    for _ in 0..200 {
        let (commit, place) = with_a_changed_byte(&commit, &mut dice)?;
        for read in trap.read(&Event::Commit(commit)) {
            assert!(read.is_err(), "the byte {place} of the commit");
        }
        let mut group = trap.object.clone();
        let (tree, place) = with_a_changed_byte(&group.ratchet_tree, &mut dice)?;
        group.ratchet_tree = tree;
        assert_nobody_joins(&mut trap, &group, &format!("the byte {place} of the tree"));
        let mut group = trap.object.clone();
        let (information, place) = with_a_changed_byte(&group.group_info, &mut dice)?;
        group.group_info = information;
        assert_nobody_joins(&mut trap, &group, &format!("the byte {place} of the group"));
    }
    trap.assert_undisturbed()
}

#[test]
fn nothing_may_stand_behind_a_commit_or_a_group() -> TestResult {
    let mut trap = Trap::new(CHEATER, Nothing)?;
    let mut commit = trap.commit(|commit| Ok(commit))?;
    commit.commit.push(0);
    let author = trap.cheater.device;
    for verdict in trap.judge(&commit, &author) {
        assert_eq!(verdict, Err(None));
    }
    let mut group = trap.object.clone();
    group.ratchet_tree.push(0);
    assert_nobody_joins(&mut trap, &group, "a longer tree");
    let mut group = trap.object.clone();
    group.group_info.push(0);
    assert_nobody_joins(&mut trap, &group, "a longer group");
    trap.assert_undisturbed()
}

/// Returns the bytes and the place of the changed one.
fn with_a_changed_byte(bytes: &[u8], dice: &mut Dice) -> TestResult<(Vec<u8>, usize)> {
    let mut changed = bytes.to_vec();
    let place = dice.roll(changed.len());
    changed[place] ^= u8::try_from(1 + dice.roll(255))?;
    Ok((changed, place))
}

fn assert_nobody_joins(trap: &mut Trap, group: &GroupObject, name: &str) {
    let id = trap.id;
    for victim in &mut trap.victims {
        assert!(victim.join(id, group).is_err(), "{name}");
    }
}
