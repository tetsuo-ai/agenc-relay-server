#![forbid(unsafe_code)]

//! Conversations from their creation to the last member.

mod common;

use agenc_relay_conversations::EncodingError;
use agenc_relay_conversations::client::{Applied, Client, Edit, Error, Message, Preview};
use agenc_relay_conversations::identity::{ConversationId, Device};
use agenc_relay_conversations::message::{Comparison, Content, ContentKind};
use agenc_relay_conversations::policy::{Channel, JoinRule, PostingRule, Role};
use agenc_relay_conversations::rules::Violation;
use agenc_relay_conversations::service::{Claimed, Commit, Event, Failure, Package};
use agenc_relay_types::NetworkId;
use common::kit::{Backend, Kit, Rows};
use common::*;

#[test]
fn a_direct_conversation() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut ann_laptop = Phone::new(person(1), &rosters);
    let mut bob_phone = Phone::with(Backend::Rust, person(2), &rosters);
    let mut bob_laptop = Phone::new(person(2), &rosters);
    let mut relay = ann_phone.create(&direct(2, 1), &rosters);

    // The creator adds everybody with one commit.
    let change = ann_phone.add(&mut relay, &mut [&mut ann_laptop, &mut bob_phone]);
    assert_eq!(change.committer, ann_phone.device);
    assert_eq!(change.added, [ann_laptop.device, bob_phone.device]);
    // Bob gets his first device in the group. Ann's own account does not have to accept her.
    assert_eq!(change.newcomers, [account(2)]);
    assert!(!change.joined && change.removed.is_empty() && change.expelled.is_empty());
    assert_eq!(relay.epoch, 1);
    assert_talk(
        &mut relay,
        &mut [&mut ann_phone, &mut ann_laptop, &mut bob_phone],
    );

    // Bob has a device in the group, so another one of his makes him no newcomer.
    let mut bob_tablet = Phone::new(person(2), &rosters);
    let change = ann_phone.add(&mut relay, &mut [&mut bob_tablet]);
    assert_eq!(change.added, [bob_tablet.device]);
    assert!(change.newcomers.is_empty());

    // A newly linked device adds itself.
    let change = bob_laptop.join(&mut relay).unwrap();
    assert!(change.joined);
    assert_eq!(change.committer, bob_laptop.device);
    assert!(change.added.is_empty() && change.newcomers.is_empty());
    assert_talk(
        &mut relay,
        &mut [
            &mut ann_phone,
            &mut ann_laptop,
            &mut bob_phone,
            &mut bob_laptop,
        ],
    );

    // Unlinking: any device removes the leaf that is no longer certified.
    relay.unlink(&ann_laptop.device);
    bob_phone.sync(&relay);
    let gone = bob_phone.uncertified(&rosters);
    assert_eq!(gone, [ann_laptop.device]);
    let change = bob_phone.remove(&mut relay, &gone);
    assert_eq!(change.removed, gone);
    assert_eq!(change.expelled, gone);
    let last = ann_laptop.sync(&relay).pop();
    assert!(matches!(last, Some(Read::Removed(_))));
    assert!(!ann_laptop.group().is_active());
    assert_talk(
        &mut relay,
        &mut [&mut ann_phone, &mut bob_phone, &mut bob_laptop],
    );
}

#[test]
fn a_channel() {
    let rosters = Rosters::default();
    let (ann, bob, cat, dan) = (person(1), person(2), person(3), person(4));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut bob_phone = Phone::new(bob, &rosters);
    let mut cat_phone = Phone::new(cat, &rosters);
    let mut dan_phone = Phone::new(dan, &rosters);

    let mut rules = channel(&[ann], JoinRule::Invited);
    let mut relay = ann_phone.create(&policy(rules.clone()), &rosters);

    // Bob is invited with his key packages: one commit names and adds him.
    rules.participants = channel(&[ann, bob], JoinRule::Invited).participants;
    let package = ann_phone.check(&relay, &bob_phone);
    assert_eq!(*package.device(), bob_phone.device);
    let change = ann_phone.commit(
        &mut relay,
        Edit {
            policy: Some(policy(rules.clone())),
            add: vec![package],
            ..Edit::default()
        },
    );
    assert_eq!(change.added, [bob_phone.device]);
    assert_eq!(change.newcomers, [bob.account]);
    assert_eq!(change.policy, policy(rules.clone()));
    assert_eq!(bob_phone.enter(&relay), ann_phone.device);
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_phone]);

    // Cat is not invited and cannot join. Then she is named without key packages, and joins by
    // herself.
    let refused = cat_phone.client().join(CONVERSATION, &relay.group, 0);
    assert!(matches!(refused, Err(Error::Rule(_))));
    rules.participants = channel(&[ann, bob, cat], JoinRule::Invited).participants;
    let change = ann_phone.set_policy(&mut relay, &policy(rules.clone()));
    assert_eq!(change.newcomers, [cat.account]);
    let change = cat_phone.join(&mut relay).unwrap();
    assert!(change.newcomers.is_empty());
    assert_talk(
        &mut relay,
        &mut [&mut ann_phone, &mut bob_phone, &mut cat_phone],
    );

    // The channel opens, and Dan comes in without an invitation.
    rules.join = JoinRule::Open;
    ann_phone.set_policy(&mut relay, &policy(rules.clone()));
    let change = dan_phone.join(&mut relay).unwrap();
    assert!(change.newcomers.is_empty());
    assert_talk(
        &mut relay,
        &mut [
            &mut ann_phone,
            &mut bob_phone,
            &mut cat_phone,
            &mut dan_phone,
        ],
    );

    // Ann bans Dan: his leaf goes in the same commit, and he cannot return.
    rules.banned = vec![dan.account];
    let change = ann_phone.set_policy(&mut relay, &policy(rules.clone()));
    assert_eq!(change.removed, [dan_phone.device]);
    assert!(change.expelled.is_empty());
    let last = dan_phone.sync(&relay).pop();
    assert!(matches!(last, Some(Read::Removed(_))));
    let refused = dan_phone.client().join(CONVERSATION, &relay.group, 0);
    assert!(matches!(refused, Err(Error::Rule(_))));

    // Bob becomes an admin, Ann steps down, and Bob removes Cat.
    let role = |rules: &mut Channel, who, role| {
        for participant in &mut rules.participants {
            if participant.principal == who {
                participant.role = role;
            }
        }
    };
    role(&mut rules, bob, Role::Admin);
    ann_phone.set_policy(&mut relay, &policy(rules.clone()));
    role(&mut rules, ann, Role::Member);
    ann_phone.set_policy(&mut relay, &policy(rules.clone()));
    rules.participants.retain(|p| p.principal != cat);
    rules.join = JoinRule::Invited;
    let change = bob_phone.set_policy(&mut relay, &policy(rules));
    assert_eq!(change.removed, [cat_phone.device]);
    let last = cat_phone.sync(&relay).pop();
    assert!(matches!(last, Some(Read::Removed(_))));
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_phone]);

    // Whoever is out deletes everything.
    let mut group = cat_phone.group.take().unwrap();
    cat_phone.client().forget(&mut group).unwrap();
    assert!(cat_phone.kit.snapshot().is_empty());
}

/// Leaving is one request for all devices of a person. Any member then removes the leaves.
#[test]
fn leaving() {
    let rosters = Rosters::default();
    let (ann, bob, cat) = (person(1), person(2), person(3));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut bob_phone = Phone::new(bob, &rosters);
    let mut bob_laptop = Phone::new(bob, &rosters);
    let mut cat_phone = Phone::new(cat, &rosters);
    let mut rules = channel(&[ann, bob, cat], JoinRule::Invited);
    let mut relay = ann_phone.create(&policy(rules.clone()), &rosters);
    ann_phone.add(
        &mut relay,
        &mut [&mut bob_phone, &mut bob_laptop, &mut cat_phone],
    );
    cat_phone.sync(&relay);

    // Not before he has asked for it. The crate says about whom the relay has to decide.
    let both = [bob_phone.device, bob_laptop.device];
    let edit = Edit {
        remove: both.to_vec(),
        ..Edit::default()
    };
    let commit = cat_phone.prepare(edit).unwrap();
    let next = relay.check(&cat_phone.device, &commit).unwrap();
    assert_eq!(next.change.expelled, both);
    assert!(matches!(
        relay.commit(&cat_phone.device, &commit),
        Err(Failure::Invalid { .. })
    ));
    relay.leave(&bob_phone.device).unwrap();
    // The entry `left` does not end the epoch, but whoever commits has to know it.
    let refused = relay.commit(&cat_phone.device, &commit);
    assert_eq!(refused, Err(Failure::Stale { epoch: 1, head: 2 }));
    let commit = Commit { after: 2, ..commit };
    relay.commit(&cat_phone.device, &commit).unwrap();
    assert!(matches!(
        ann_phone.sync(&relay)[..],
        [Read::Left(account), Read::Changed(_)] if account == bob.account
    ));
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut cat_phone]);

    // He is still named and comes back by himself. That ends the leaving.
    bob_laptop.join(&mut relay).unwrap();
    assert!(relay.left.is_empty());
    assert_talk(
        &mut relay,
        &mut [&mut ann_phone, &mut cat_phone, &mut bob_laptop],
    );

    // He leaves again, and this time an admin takes him out of the policy.
    relay.leave(&bob_laptop.device).unwrap();
    rules.participants.retain(|p| p.principal != bob);
    let change = ann_phone.set_policy(&mut relay, &policy(rules));
    assert_eq!(change.removed, [bob_laptop.device]);
    assert!(change.expelled.is_empty());
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut cat_phone]);
    let refused = bob_laptop.client().join(CONVERSATION, &relay.group, 0);
    assert!(matches!(refused, Err(Error::Rule(_))));
}

/// A person leaves, and one of the devices joins again before anybody has removed the leaves.
#[test]
fn coming_back_while_leaving() {
    let rosters = Rosters::default();
    let (ann, bob) = (person(1), person(2));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut bob_phone = Phone::new(bob, &rosters);
    let mut bob_laptop = Phone::new(bob, &rosters);
    let rules = policy(channel(&[ann, bob], JoinRule::Invited));
    let mut relay = ann_phone.create(&rules, &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone, &mut bob_laptop]);
    relay.leave(&bob_phone.device).unwrap();

    let change = bob_phone.join(&mut relay).unwrap();
    assert_eq!(change.removed, [bob_phone.device]);
    // The leaf of the laptop is still in the group, and nobody may remove it any more.
    ann_phone.sync(&relay);
    let edit = Edit {
        remove: vec![bob_laptop.device],
        ..Edit::default()
    };
    let commit = ann_phone.prepare(edit).unwrap();
    assert!(relay.commit(&ann_phone.device, &commit).is_err());
    ann_phone.discard();
    assert_talk(
        &mut relay,
        &mut [&mut ann_phone, &mut bob_phone, &mut bob_laptop],
    );
}

/// A person leaves, and somebody adds another one of the devices before the leaves are removed. The
/// commit names no newcomer, but the relay asks the person like one.
#[test]
fn being_added_again_after_leaving() {
    let rosters = Rosters::default();
    let (ann, bob) = (person(1), person(2));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut bob_phone = Phone::new(bob, &rosters);
    let bob_laptop = Phone::new(bob, &rosters);
    let rules = policy(channel(&[ann, bob], JoinRule::Invited));
    let mut relay = ann_phone.create(&rules, &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone]);
    relay.leave(&bob_phone.device).unwrap();
    ann_phone.sync(&relay);

    let edit = Edit {
        add: vec![ann_phone.check(&relay, &bob_laptop)],
        ..Edit::default()
    };
    let commit = ann_phone.prepare(edit).unwrap();
    let next = relay.check(&ann_phone.device, &commit).unwrap();
    assert!(next.change.newcomers.is_empty());
    relay.shy.insert(bob.account);
    assert_eq!(
        relay.commit(&ann_phone.device, &commit),
        Err(Failure::Forbidden)
    );
    relay.shy.clear();
    relay.commit(&ann_phone.device, &commit).unwrap();
    assert!(relay.left.is_empty());
}

#[test]
fn a_device_without_its_state_replaces_its_older_leaf() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut bob_phone = Phone::new(person(2), &rosters);
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone]);

    bob_phone.kit = Kit::new(Backend::Libcrux);
    let change = bob_phone.join(&mut relay).unwrap();
    assert_eq!(change.removed, [bob_phone.device]);
    // It is the leaf of the same principal, so nobody has to judge the removal.
    assert!(change.expelled.is_empty() && change.newcomers.is_empty());
    assert_eq!(ann_phone.leaves().len(), 2);
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_phone]);
}

/// Only the relay knows, when a commit arrives, who is certified and who has left. A member that
/// reads the log later accepts every removal and sees who made it.
#[test]
fn a_late_reader_accepts_every_removal() {
    let rosters = Rosters::default();
    let (ann, bob, cat) = (person(1), person(2), person(3));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut bob_phone = Phone::new(bob, &rosters);
    let mut cat_phone = Phone::new(cat, &rosters);
    let rules = policy(channel(&[ann, bob, cat], JoinRule::Invited));
    let mut relay = ann_phone.create(&rules, &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone, &mut cat_phone]);

    // Bob unlinks the phone, Ann removes it, and he lists it again.
    relay.unlink(&bob_phone.device);
    ann_phone.remove(&mut relay, &[bob_phone.device]);
    rosters.link(&bob_phone.device);

    let read = cat_phone.sync(&relay);
    let [Read::Directory(account), Read::Changed(change)] = &read[..] else {
        panic!("{read:?}");
    };
    assert_eq!(*account, bob.account);
    assert_eq!(change.committer, ann_phone.device);
    assert_eq!(change.expelled, [bob_phone.device]);
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut cat_phone]);
}

/// Bob lost his only phone and has a new one. The leaf of the old one is in the group and not
/// certified, the external commit may not remove it, and Ann is offline. The new phone has to use
/// the group nevertheless.
#[test]
fn a_new_phone_removes_the_old_one() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut old = Phone::new(person(2), &rosters);
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    ann_phone.add(&mut relay, &mut [&mut old]);

    relay.unlink(&old.device);
    let mut new = Phone::new(person(2), &rosters);
    let change = new.join(&mut relay).unwrap();
    assert!(change.removed.is_empty());
    let gone = new.uncertified(&rosters);
    assert_eq!(gone, [old.device]);
    let change = new.remove(&mut relay, &gone);
    // It is a device of his own account.
    assert!(change.expelled.is_empty());
    new.say(&mut relay, "it is me again");
    assert_eq!(ann_phone.hear(&relay), ["it is me again"]);
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut new]);
}

/// Bob has a new root key. For the group he is another person: the old leaf is not certified any
/// more, and an admin has to invite the new identity.
#[test]
fn a_changed_root_key_is_a_new_identity() {
    let rosters = Rosters::default();
    let (ann, bob) = (person(1), person(2));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut old = Phone::new(bob, &rosters);
    let mut relay = ann_phone.create(&policy(channel(&[ann, bob], JoinRule::Invited)), &rosters);
    ann_phone.add(&mut relay, &mut [&mut old]);

    let mut new = Phone::new(renewed(2), &rosters);
    relay.announce(bob.account);
    ann_phone.sync(&relay);
    assert_eq!(ann_phone.uncertified(&rosters), [old.device]);
    let refused = new.client().join(CONVERSATION, &relay.group, 0);
    assert!(matches!(refused, Err(Error::Rule(_))));

    // The old leaf goes because the new policy does not admit it.
    let rules = policy(channel(&[ann, renewed(2)], JoinRule::Invited));
    let change = ann_phone.set_policy(&mut relay, &rules);
    assert_eq!(change.removed, [old.device]);
    assert!(change.expelled.is_empty());
    // The policy named the account before. Nobody has to accept anybody.
    assert!(change.newcomers.is_empty());
    new.join(&mut relay).unwrap();
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut new]);
}

/// A laptop reads its Welcome a week late. The tree is from the time of the Welcome, and the
/// rosters are from today: a device that was unlinked in the meantime is still a leaf. Only at the
/// end of the log is everything right.
#[test]
fn a_late_welcome_shows_an_unlinked_device() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut ann_tablet = Phone::new(person(1), &rosters);
    let mut bob_laptop = Phone::new(person(2), &rosters);
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    let add = vec![
        ann_phone.check(&relay, &ann_tablet),
        ann_phone.check(&relay, &bob_laptop),
    ];
    ann_phone.commit(
        &mut relay,
        Edit {
            add,
            ..Edit::default()
        },
    );
    ann_tablet.enter(&relay);
    relay.unlink(&ann_tablet.device);
    let tablet = ann_tablet.device;
    ann_phone.remove(&mut relay, &[tablet]);
    ann_phone.say(&mut relay, "welcome");

    bob_laptop.enter(&relay);
    assert_eq!(bob_laptop.uncertified(&rosters), [ann_tablet.device]);
    assert_eq!(bob_laptop.hear(&relay), ["welcome"]);
    assert!(bob_laptop.uncertified(&rosters).is_empty());
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_laptop]);
}

/// A device without its state joins again, another commit is faster, and the refusal is lost. The
/// relay still calls the device a member, because of its older leaf, but the state it has is of a
/// group that never was.
#[test]
fn a_join_with_an_unknown_outcome_has_to_be_repeated() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut bob_phone = Phone::new(person(2), &rosters);
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone]);

    bob_phone.kit.restore(Rows::default());
    let (group, commit) = bob_phone
        .client()
        .join(CONVERSATION, &relay.group, 0)
        .unwrap();
    ann_phone.refresh(&mut relay);
    assert_eq!(
        relay.commit(&bob_phone.device, &commit),
        Err(Failure::Stale { epoch: 2, head: 2 })
    );
    // Epoch and membership look right.
    assert_eq!(group.epoch().as_u64(), relay.epoch);
    assert!(relay.members.contains_key(&bob_phone.device));
    bob_phone.group = Some(group);
    bob_phone.position = relay.head();
    ann_phone.say(&mut relay, "are you there?");
    assert!(matches!(
        bob_phone.sync(&relay)[..],
        [Read::Unreadable(Error::Mls(_))]
    ));
    // Bob cannot process the next commit either. That is not Ann's fault, and nobody is named.
    let commit = ann_phone.prepare(Edit::default()).unwrap();
    relay.commit(&ann_phone.device, &commit).unwrap();
    assert!(matches!(bob_phone.catch_up(&relay), Err(Error::Mls(_))));
    assert_eq!(bob_phone.author(&commit.commit), None);

    // Another external commit settles it, whatever became of the first.
    bob_phone.join(&mut relay).unwrap();
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_phone]);
}

/// All state is in the storage: a program that ends between any two steps continues where it was.
#[test]
fn a_restart_between_any_two_steps() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut bob_phone = Phone::new(person(2), &rosters);
    assert!(ann_phone.client().load(CONVERSATION).unwrap().is_none());
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    ann_phone.load();

    let add = vec![ann_phone.check(&relay, &bob_phone)];
    let commit = ann_phone
        .prepare(Edit {
            add,
            ..Edit::default()
        })
        .unwrap();
    // The commit is prepared, and the program ends before the answer.
    ann_phone.load();
    relay.commit(&ann_phone.device, &commit).unwrap();
    ann_phone.sync(&relay);
    ann_phone.load();
    bob_phone.enter(&relay);
    bob_phone.load();
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_phone]);

    // The same with a commit that loses.
    ann_phone.prepare(Edit::default()).unwrap();
    ann_phone.load();
    bob_phone.refresh(&mut relay);
    bob_phone.load();
    ann_phone.sync(&relay);
    ann_phone.load();
    assert!(ann_phone.group().pending_commit().is_none());
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_phone]);

    // A message that is encrypted but not sent does not use its key twice.
    let first = ann_phone.encrypt("first");
    ann_phone.load();
    let second = ann_phone.encrypt("second");
    for message in [&first, &second] {
        relay.send(&ann_phone.device, message).unwrap();
    }
    assert_eq!(bob_phone.hear(&relay), ["first", "second"]);
}

/// The relay hands a last-resort key package out more than once.
#[test]
fn a_last_resort_key_package_works_twice() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut bob_phone = Phone::new(person(2), &rosters);
    let last_resort = bob_phone.client().key_package(NOW).unwrap();
    let one_time = bob_phone.client().key_package(NOW).unwrap();
    let claimed = |package: &[u8]| Claimed {
        device: bob_phone.device.id(),
        package: Package(package.to_vec()),
    };
    let packages = [&last_resort, &last_resort, &one_time].map(|new| claimed(&new.package));
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    let roster = rosters.get(account(2)).unwrap();

    for (package, is_last_resort) in packages.iter().zip([true, true, false]) {
        let add = ann_phone.client().check_package(package, &roster, NOW);
        ann_phone.commit(
            &mut relay,
            Edit {
                add: vec![add.unwrap()],
                ..Edit::default()
            },
        );
        let (_, welcome) = relay.members[&bob_phone.device].welcome.clone().unwrap();
        let known = [last_resort.reference.clone()];
        let enter = || {
            bob_phone
                .client()
                .enter(CONVERSATION, &welcome, &known, relay.epoch - 1)
        };
        let entered = enter().unwrap();
        assert_eq!(entered.with_last_resort, is_last_resort);
        // The keys of a one-time package are gone.
        assert_eq!(enter().is_ok(), is_last_resort);
        bob_phone.load();
        bob_phone.position = welcome.sequence;
        // Bob goes out again and comes back with the next package.
        ann_phone.say(&mut relay, "hello");
        let read = bob_phone.sync(&relay);
        assert!(matches!(&read[..], [Read::Text(_, text, _)] if text == "hello"));
        relay.unlink(&bob_phone.device);
        ann_phone.remove(&mut relay, &[bob_phone.device]);
        rosters.link(&bob_phone.device);
    }

    // The device throws a package away that it has replaced.
    let count = bob_phone.kit.snapshot().len();
    bob_phone
        .client()
        .drop_key_package(&last_resort.reference)
        .unwrap();
    assert_eq!(bob_phone.kit.snapshot().len(), count - 1);
}

/// In a channel in which only admins post, the relay refuses the messages of others. If it lets one
/// in, the clients ignore it, and the history goes on.
#[test]
fn only_admins_post_in_a_quiet_channel() {
    let rosters = Rosters::default();
    let (ann, bob, cat) = (person(1), person(2), person(3));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut bob_phone = Phone::new(bob, &rosters);
    let mut cat_phone = Phone::new(cat, &rosters);
    let mut rules = channel(&[ann, bob, cat], JoinRule::Invited);
    rules.posting = PostingRule::Admins;
    let mut relay = ann_phone.create(&policy(rules), &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone, &mut cat_phone]);

    let message = bob_phone.encrypt("me too");
    assert_eq!(
        relay.send(&bob_phone.device, &message),
        Err(Failure::Forbidden)
    );
    let read = cat_phone.read(&Event::Message(message.message)).unwrap();
    let Read::Other(Message::NotPermitted { device }) = read else {
        panic!("{read:?}");
    };
    assert_eq!(device, bob_phone.device);

    // Ann has never seen Bob's message. Cat notices it as soon as Ann has seen any message: the
    // relay has shown them different histories.
    ann_phone.say(&mut relay, "silence");
    ann_phone.say(&mut relay, "please");
    let compared: Vec<_> = cat_phone
        .sync(&relay)
        .into_iter()
        .map(|read| match read {
            Read::Text(_, _, compared) => compared,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(compared, [Comparison::Same, Comparison::Different]);
}

/// An account that does not accept the committer cannot be added or named, but it may join an open
/// channel by itself.
#[test]
fn nobody_is_added_against_his_will() {
    let rosters = Rosters::default();
    let (ann, bob) = (person(1), person(2));
    let mut ann_phone = Phone::new(ann, &rosters);
    let mut ann_laptop = Phone::new(ann, &rosters);
    let mut bob_phone = Phone::new(bob, &rosters);
    let mut rules = channel(&[ann], JoinRule::Open);
    let mut relay = ann_phone.create(&policy(rules.clone()), &rosters);
    relay.shy.extend([ann.account, bob.account]);

    // Ann's own account is not asked.
    ann_phone.add(&mut relay, &mut [&mut ann_laptop]);
    let add = ann_phone.check(&relay, &bob_phone);
    rules.participants = channel(&[ann, bob], JoinRule::Open).participants;
    let named = Edit {
        policy: Some(policy(rules)),
        ..Edit::default()
    };
    let added = Edit {
        add: vec![add],
        ..Edit::default()
    };
    for edit in [named.clone(), added] {
        let commit = ann_phone.prepare(edit).unwrap();
        let next = relay.check(&ann_phone.device, &commit).unwrap();
        assert_eq!(next.change.newcomers, [bob.account]);
        assert_eq!(
            relay.commit(&ann_phone.device, &commit),
            Err(Failure::Forbidden)
        );
        ann_phone.discard();
    }
    bob_phone.join(&mut relay).unwrap();
    // He has a device in the group now, but the policy names him for the first time.
    ann_phone.sync(&relay);
    let commit = ann_phone.prepare(named).unwrap();
    let next = relay.check(&ann_phone.device, &commit).unwrap();
    assert_eq!(next.change.newcomers, [bob.account]);
    ann_phone.discard();
    assert_talk(
        &mut relay,
        &mut [&mut ann_phone, &mut ann_laptop, &mut bob_phone],
    );
}

/// Devices do not go back: a group at an epoch that they have already passed is refused, and so is
/// another group than the one that they asked for.
#[test]
fn an_old_or_foreign_group_is_refused() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut bob_phone = Phone::new(person(2), &rosters);
    let mut bob_laptop = Phone::new(person(2), &rosters);
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone]);
    let old = relay.group.clone();
    ann_phone.refresh(&mut relay);
    ann_phone.add(&mut relay, &mut [&mut bob_laptop]);

    // The commit leads from epoch 1 to epoch 2.
    let client = bob_phone.client();
    assert!(client.join(CONVERSATION, &old, 1).is_ok());
    let refused = client.join(CONVERSATION, &old, 2);
    assert_eq!(refused.err(), Some(Error::WrongGroup));
    let other = ConversationId::from_bytes([2; 32]);
    let refused = client.join(other, &old, 0);
    assert_eq!(refused.err(), Some(Error::WrongGroup));

    let (_, welcome) = relay.members[&bob_laptop.device].welcome.clone().unwrap();
    let mut another = Phone::new(person(2), &rosters);
    another.kit = Kit::new(Backend::Libcrux);
    let new = another.package();
    let roster = rosters.get(account(2)).unwrap();
    let add = ann_phone.client().check_package(&new, &roster, NOW);
    ann_phone.commit(
        &mut relay,
        Edit {
            add: vec![add.unwrap()],
            ..Edit::default()
        },
    );
    let (epoch, welcome_of_another) = relay.members[&another.device].welcome.clone().unwrap();
    let rows = another.kit.snapshot();
    let enter = |conversation, known| {
        another.kit.restore(rows.clone());
        another
            .client()
            .enter(conversation, &welcome_of_another, &[], known)
            .err()
    };
    assert_eq!(enter(CONVERSATION, epoch), Some(Error::WrongGroup));
    assert_eq!(enter(other, 0), Some(Error::WrongGroup));
    assert_eq!(enter(CONVERSATION, epoch - 1), None);
    // A Welcome for somebody else.
    assert!(matches!(
        another.client().enter(CONVERSATION, &welcome, &[], 0),
        Err(Error::Mls(_))
    ));
}

/// A person who is invited, or whose device cannot join, sees what the conversation is. The state
/// of the device stays as it is.
#[test]
fn a_group_seen_from_the_outside() {
    let rosters = Rosters::default();
    let (ann, bob) = (person(1), person(2));
    let mut ann_phone = Phone::new(ann, &rosters);
    let bob_phone = Phone::new(bob, &rosters);
    let rules = policy(channel(&[ann, bob], JoinRule::Invited));
    let relay = ann_phone.create(&rules, &rosters);
    let seen = Preview {
        policy: rules,
        devices: vec![ann_phone.device],
    };

    let client = bob_phone.client();
    let rows = bob_phone.kit.snapshot();
    let preview = client.preview(CONVERSATION, &relay.group);
    assert_eq!(preview, Ok(seen.clone()));
    assert!(rows == bob_phone.kit.snapshot());

    // The policy names the older root key of this device's account.
    let renewed = Phone::new(renewed(2), &rosters);
    let refused = renewed.client().join(CONVERSATION, &relay.group, 0);
    assert_eq!(refused.err(), Some(Error::Rule(Violation::NotAdmitted)));
    let preview = renewed.client().preview(CONVERSATION, &relay.group);
    assert_eq!(preview, Ok(seen));

    let other = ConversationId::from_bytes([2; 32]);
    let refused = client.preview(other, &relay.group);
    assert_eq!(refused, Err(Error::WrongGroup));
    let elsewhere = Client {
        network: NetworkId::from_bytes([8; 32]),
        ..client
    };
    let refused = elsewhere.preview(CONVERSATION, &relay.group);
    assert_eq!(refused, Err(Error::Rule(Violation::Network)));
    let mut changed = relay.group;
    *changed.ratchet_tree.last_mut().unwrap() ^= 1;
    let refused = client.preview(CONVERSATION, &changed);
    assert!(matches!(refused, Err(Error::Mls(_))));
}

/// What an edit cannot do.
#[test]
fn an_impossible_edit() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut bob_phone = Phone::new(person(2), &rosters);
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    ann_phone.add(&mut relay, &mut [&mut bob_phone]);
    let own = ann_phone.device;
    let rows = ann_phone.kit.snapshot();
    let seen = bob_phone.history.newest();

    // Nobody removes himself with a commit.
    let itself = Edit {
        remove: vec![own],
        ..Edit::default()
    };
    assert!(matches!(ann_phone.prepare(itself), Err(Error::Mls(_))));
    // A direct conversation stays as it is.
    let policy = Edit {
        policy: Some(direct(1, 3)),
        ..Edit::default()
    };
    assert!(matches!(ann_phone.prepare(policy), Err(Error::Rule(_))));
    ann_phone.load();
    assert!(ann_phone.group().pending_commit().is_none());
    // Devices that are not in the group do not matter.
    let stranger = Device::new(person(3), b"key");
    let change = ann_phone.remove(&mut relay, &[stranger]);
    assert!(change.removed.is_empty());
    assert_ne!(ann_phone.kit.snapshot(), rows);
    assert_talk(&mut relay, &mut [&mut ann_phone, &mut bob_phone]);

    // A second commit before the outcome of the first one is known.
    let first = ann_phone.prepare(Edit::default()).unwrap();
    assert!(matches!(
        ann_phone.prepare(Edit::default()),
        Err(Error::Mls(_))
    ));
    relay.commit(&ann_phone.device, &first).unwrap();
    let (client, group) = ann_phone.both();
    let applied = client.read_commit(group, &first.commit).unwrap();
    assert!(matches!(applied, Applied::Changed(_)));

    // Whoever was removed neither commits nor writes, also when another device has taken the place
    // in the tree.
    relay.unlink(&bob_phone.device);
    let bob_laptop = Phone::new(person(2), &rosters);
    ann_phone.position = relay.head();
    let replace = Edit {
        add: vec![ann_phone.check(&relay, &bob_laptop)],
        remove: vec![bob_phone.device],
        ..Edit::default()
    };
    ann_phone.commit(&mut relay, replace);
    bob_phone.sync(&relay);
    assert_eq!(
        ann_phone.leaf_of(&bob_laptop.device),
        bob_phone.group().own_leaf_index()
    );
    assert!(matches!(
        bob_phone.prepare(Edit::default()),
        Err(Error::Mls(_))
    ));
    let (client, group) = bob_phone.both();
    let content = Content::new(NOW, seen, ContentKind::Text, "hello?".into());
    assert!(matches!(client.send(group, &content), Err(Error::Mls(_))));
}

/// An admin who takes himself out of the policy would have to remove himself.
#[test]
fn an_admin_stays_in_the_policy() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let invited = |people: &[_]| policy(channel(people, JoinRule::Invited));
    ann_phone.create(&invited(&[person(1), person(2)]), &rosters);
    let error = ann_phone.prepare(Edit {
        policy: Some(invited(&[person(2)])),
        ..Edit::default()
    });
    assert!(matches!(error, Err(Error::Mls(_))));
    assert!(ann_phone.group().pending_commit().is_none());
}

#[test]
fn a_commit_adds_at_most_16_devices() {
    let rosters = Rosters::default();
    let mut ann_phone = Phone::new(person(1), &rosters);
    let mut relay = ann_phone.create(&direct(1, 2), &rosters);
    let mut others: Vec<_> = (0..16).map(|_| Phone::new(person(2), &rosters)).collect();
    others.push(Phone::new(person(1), &rosters));
    let mut add: Vec<_> = others
        .iter()
        .map(|phone| ann_phone.check(&relay, phone))
        .collect();
    let too_many = Edit {
        add: add.clone(),
        ..Edit::default()
    };
    let error = ann_phone.prepare(too_many).err();
    assert_eq!(error, Some(Error::Encoding(EncodingError::Limit)));
    add.truncate(16);
    let change = ann_phone.commit(
        &mut relay,
        Edit {
            add,
            ..Edit::default()
        },
    );
    assert_eq!(change.added.len(), 16);
}

/// Old private keys do not pile up: after many epochs the storage has as many rows as at the
/// start, and a removed device can delete everything.
#[test]
fn nothing_is_left_behind() {
    let rosters = Rosters::default();
    let people: Vec<_> = (1..=4).map(person).collect();
    let mut phones: Vec<_> = people.iter().map(|p| Phone::new(*p, &rosters)).collect();
    let rules = policy(channel(&people, JoinRule::Open));
    let mut relay = phones[0].create(&rules, &rosters);
    for phone in &mut phones[1..] {
        phone.join(&mut relay).unwrap();
    }
    for phone in &mut phones {
        phone.sync(&relay);
    }
    let count =
        |phones: &[Phone]| -> Vec<_> { phones.iter().map(|p| p.kit.snapshot().len()).collect() };
    let rows = count(&phones);
    for round in 0..12 {
        phones[round % 4].refresh(&mut relay);
        for phone in &mut phones {
            phone.sync(&relay);
        }
        // A commit that loses against another one.
        phones[(round + 1) % 4].prepare(Edit::default()).unwrap();
        phones[(round + 2) % 4].refresh(&mut relay);
        for phone in &mut phones {
            phone.sync(&relay);
        }
    }
    assert_eq!(rows, count(&phones));
    for phone in &mut phones {
        let mut group = phone.group.take().unwrap();
        phone.client().forget(&mut group).unwrap();
        assert_eq!(phone.kit.snapshot().len(), 0);
    }
}
