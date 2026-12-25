//! What a change of an account means for its conversations.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::{Device, Principal};
use agenc_relay_conversations::limits::{
    MAX_ACCOUNT_CONVERSATIONS, MAX_CONVERSATION_DEVICES, MAX_TOPIC_BYTES,
};
use agenc_relay_conversations::policy::{Channel, JoinRule, Kind, Role};
use agenc_relay_conversations::service::{
    Close, Event, FindChannel, GetRosters, GroupObject, Item, Known, Leave, Notice, RosterEntry,
    Standing, Sync,
};
use agenc_relay_conversations::stored::{
    Member as Reader, Phase, StoredConversation, StoredLog, StoredMembers,
};
use agenc_relay_testkit::account_id;
use agenc_relay_testkit::chats::Heard;
use agenc_relay_types::{AccountId, AccountRandomId};

use super::desk::{Desk, TestResult};
use super::limits::room;
use super::people::{Member, direct, name_as, open_channel, policy};
use super::upkeep::{rows, state};
use super::*;
use crate::conversations::state::certifies;

#[tokio::test]
async fn a_channel_ends_with_its_last_admin() -> TestResult {
    end_with_the_last_admin(false).await?;
    end_with_the_last_admin(true).await
}

async fn end_with_the_last_admin(bob_leaves: bool) -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    let phone = &mut ann.phones[0];
    let mut channel = open_channel("#talk", &[phone.device().principal]);
    let id = desk.create(phone, &policy(channel.clone())).await?;
    for member in [&mut bob, &mut eve] {
        desk.join(&mut member.phones[0], id).await?;
        desk.catch_up(phone, id).await?;
    }
    name_as(&mut channel, bob.principal(), Role::Admin);
    let edit = Edit {
        policy: Some(policy(channel)),
        ..Edit::default()
    };
    desk.commit_as(phone, id, edit).await?;
    desk.catch_up(&mut eve.phones[0], id).await?;
    desk.take_notices();

    // One of the two is enough. The others read that the other one is gone.
    let user = desk.user_of(&eve.phones[0])?;
    let expected = if bob_leaves {
        let leave = Leave { conversation: id };
        desk.ask_as(&bob.phones[0], &leave).await??;
        Heard::Left(bob.account())
    } else {
        desk.delete_account(bob.account()).await?;
        desk.settle().await?;
        Heard::Directory(bob.account())
    };
    assert_eq!(desk.take_notices()[&user].len(), 1);
    let heard = desk.catch_up(&mut eve.phones[0], id).await?;
    assert_eq!(heard, [expected]);

    // The policy still names Bob, but nobody is there any more to lead the channel.
    desk.delete_account(ann.account()).await?;
    desk.settle().await?;
    assert_eq!(desk.take_notices()[&user], [Notice::Changed]);
    let find = FindChannel {
        name: "#talk".to_owned(),
    };
    let answer = desk.ask_as(&eve.phones[0], &find).await?;
    assert_eq!(answer, Err(Failure::NotFound));
    assert!(desk.context()?.conversations().get(id).is_none());
    desk.check(false)
}

#[tokio::test]
async fn a_device_is_known_by_its_whole_key() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let device = ann.phones[0].device();
    let mut other = device;
    other.leaf_hash[31] ^= 1;
    assert_eq!(other.id(), device.id());
    let domain = desk.context()?.domain();
    assert!(certifies(domain, &device));
    assert!(!certifies(domain, &other));
    Ok(())
}

#[tokio::test]
async fn a_member_removes_only_devices_that_have_to_go() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut bob.phones[0], id).await?;
    let phone = &mut eve.phones[0];
    desk.join(phone, id).await?;
    let device = bob.phones[0].device();
    let without_bob = || Edit {
        remove: vec![device],
        ..Edit::default()
    };
    let commit = phone.commit(id, without_bob(), desk.now())?;
    let refused = Failure::invalid("the commit removes a device that may stay");
    assert_eq!(desk.ask_as(phone, &commit).await?, Err(refused));
    phone.discard(id);

    // With another root key Bob is somebody else, although he keeps his phone.
    bob.person.renew(20);
    desk.renew(&bob.person).await?;
    let roster = bob.person.sign_roster(&bob.phones, desk.now());
    desk.install(&roster).await?;
    let heard = desk.catch_up(phone, id).await?;
    assert_eq!(
        heard,
        [
            Heard::Directory(bob.account()),
            Heard::Directory(bob.account())
        ]
    );
    desk.commit_as(phone, id, without_bob()).await?;
    desk.check(false)
}

#[tokio::test]
async fn the_others_hear_when_somebody_has_a_first_device() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let account = bob.account();
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let reader = desk.user_of(phone)?;
    let id = desk.create(phone, &talk).await?;
    desk.add_to(phone, id, &mut bob).await?;

    // Bob loses his devices, and is removed from the group.
    let device = bob.phones[0].device();
    bob.person.renew(20);
    desk.renew(&bob.person).await?;
    assert_eq!(desk.catch_up(phone, id).await?, [Heard::Directory(account)]);
    let edit = Edit {
        remove: vec![device],
        ..Edit::default()
    };
    desk.commit_as(phone, id, edit).await?;
    desk.take_notices();

    // The first device is news for everybody who shares a conversation with him, the next is not.
    desk.add_phone(&mut bob).await?;
    let notices = desk.take_notices();
    assert!(matches!(notices[&reader][..], [Notice::Entry { .. }]));
    assert_eq!(desk.catch_up(phone, id).await?, [Heard::Directory(account)]);
    desk.add_phone(&mut bob).await?;
    assert!(!desk.take_notices().contains_key(&reader));
    assert_eq!(desk.catch_up(phone, id).await?, []);
    desk.check(false)
}

#[tokio::test]
async fn after_a_new_root_key_there_is_no_roster_until_the_next_one() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let account = bob.account();
    let phone = &ann.phones[0];
    let known = desk.context()?.domain().account(account);
    let number = known.ok_or("no account")?.roster_number();
    let ask = |known| GetRosters {
        accounts: vec![Known { account, known }],
    };
    let answer = desk.ask_as(phone, &ask(number)).await??;
    assert_eq!(answer.entries, [RosterEntry::Unchanged]);

    // The number stays, but a client with the old roster may not go on with it.
    bob.person.renew(20);
    desk.renew(&bob.person).await?;
    for known in [0, number, number + 1] {
        let answer = desk.ask_as(phone, &ask(known)).await??;
        assert_eq!(answer.entries, [RosterEntry::None], "{known}");
    }
    desk.add_phone(&mut bob).await?;
    let answer = desk.ask_as(phone, &ask(number)).await??;
    assert!(matches!(answer.entries[..], [RosterEntry::Roster(_)]));
    desk.check(true)
}

#[tokio::test]
async fn a_new_root_key_needs_a_new_direct_conversation() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let account = ann.account();
    let before = direct(&ann, &bob);
    let old = desk.create(&mut ann.phones[0], &before).await?;
    let message = ann.phones[0].say(old, "hello", desk.now());
    desk.ask_as(&ann.phones[0], &message).await??;

    desk.renew_member(&mut bob, 20).await?;
    let now = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let (_, create) = phone.create(&before, desk.now());
    let refused = Failure::invalid("the root key of an account has changed");
    assert_eq!(desk.ask_as(phone, &create).await?, Err(refused));
    let new = desk.create(phone, &now).await?;

    // The old one is only there to be read. It does not count, and its group is of no use.
    assert!(state(&mut desk, phone, old).await?.frozen);
    assert!(!state(&mut desk, phone, new).await?.frozen);
    let known = desk.context()?.conversations();
    assert_eq!(known.count_of(account), 1);
    desk.sweep().await?;
    // The message, and the entry that Bob has a device again.
    assert_eq!(rows(&desk)?, (2, 1));
    desk.check(false)
}

#[tokio::test]
async fn an_admin_with_a_new_root_key_starts_the_channel_again() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let eve = desk.add_member(3, 1).await?;
    let mut channel = open_channel("#talk", &[ann.principal()]);
    channel.join = JoinRule::Invited;
    let old = desk
        .create(&mut ann.phones[0], &policy(channel.clone()))
        .await?;
    desk.add_to(&mut ann.phones[0], old, &mut bob).await?;

    // The new device finds out what the channel is from the group in which its account was.
    desk.renew_member(&mut ann, 10).await?;
    let phone = &mut ann.phones[0];
    let standing = state(&mut desk, phone, old).await?.standing;
    assert_eq!(standing, Standing::Invited);
    let group = desk.download(&eve.phones[0], old, Item::Group).await?;
    assert_eq!(group, Err(Failure::NotFound));
    let group = desk.download(phone, old, Item::Group).await??;
    let found = phone.preview(old, &GroupObject::decode(&group)?)?;
    let Kind::Channel(mut found) = found.kind else {
        return Err("no channel".into());
    };
    name_as(&mut channel, bob.principal(), Role::Member);
    assert_eq!(found.participants.len(), 2);
    assert_eq!(found.name, channel.name);
    name_as(&mut found, phone.device().principal, Role::Admin);
    let new = desk.create(phone, &policy(found)).await?;
    let other = &bob.phones[0];
    let standing = state(&mut desk, other, new).await?.standing;
    assert_eq!(standing, Standing::Invited);

    // Only admins may end it.
    let close = Close { conversation: new };
    assert_eq!(desk.ask_as(other, &close).await?, Err(Failure::Forbidden));
    assert_eq!(desk.ask_as(phone, &close).await?, Ok(()));
    desk.check(false)
}

/// A channel that is as large as possible. Except for its admin nobody in it exists.
fn large_channel(name: &str, admin: Principal) -> Channel {
    let mut channel = open_channel(name, &[admin]);
    channel.topic = "x".repeat(MAX_TOPIC_BYTES);
    for number in 1..MAX_CONVERSATION_DEVICES {
        let [high, low] = u16::try_from(number).unwrap_or_default().to_be_bytes();
        let mut account = [0xEE; 16];
        account[..2].copy_from_slice(&[high, low]);
        let account = AccountRandomId::from_bytes(account);
        let somebody = Principal {
            account: AccountId::from_random(account),
            root: [low; 32],
        };
        name_as(&mut channel, somebody, Role::Member);
    }
    channel
}

/// Fills the relay with channels like this one, each with one device of everybody whom it names.
/// In each of them an account has left.
async fn fill(
    desk: &mut Desk,
    channel: &Channel,
    admin: &Member,
    phase: Phase,
    numbers: std::ops::Range<usize>,
) -> TestResult {
    let device = admin.phones[0].device();
    let mut members = StoredMembers::default();
    for participant in &channel.participants {
        let principal = participant.principal;
        let one = if principal == device.principal {
            device
        } else {
            Device::new(principal, &[7; 1_312])
        };
        members.devices.insert(one, Reader::new(0));
    }
    for numbers in numbers.collect::<Vec<_>>().chunks(200) {
        let mut update = Update::default();
        for number in numbers {
            let name = format!("{}-{number}", channel.name);
            let channel = policy(Channel {
                name,
                ..channel.clone()
            });
            let creator = device.principal.account;
            let mut record = StoredConversation::new(channel, creator, BTreeSet::new());
            record.phase = phase;
            let mut log = StoredLog::new(desk.now(), 100);
            log.append(desk.now(), Event::Left(account_id(9)), u64::MAX)?;
            update.create(room(*number), record, members.clone(), log);
        }
        let change = Change {
            update,
            ..Change::default()
        };
        stage(desk.context()?, change).map_err(|refused| format!("refused: {refused:?}"))?;
        desk.commit().await?;
    }
    Ok(())
}

#[tokio::test]
async fn an_account_with_very_many_large_channels_can_go() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 2).await?;
    let channel = large_channel("#large", ann.principal());
    let all = 0..MAX_ACCOUNT_CONVERSATIONS;
    fill(&mut desk, &channel, &ann, Phase::Open, all).await?;
    let known = desk.context()?.conversations();
    assert_eq!(known.iter().count(), MAX_ACCOUNT_CONVERSATIONS);

    // A device that is dropped leaves a line in every log. This is one batch.
    let mut person = ann.person;
    let roster = person.sign_roster(&ann.phones[1..], desk.now());
    desk.install(&roster).await?;
    let known = desk.context()?.conversations();
    let logs = known.iter().filter_map(|(_, one)| one.log());
    let logs = logs.filter(|log| log.head() == 2);
    assert_eq!(logs.count(), MAX_ACCOUNT_CONVERSATIONS);

    desk.delete_account(person.principal().account).await?;
    assert_eq!(desk.context()?.conversations().iter().count(), 0);
    desk.settle().await?;
    desk.check(false)
}

#[tokio::test]
async fn only_so_many_replaced_conversations_are_listed() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let channel = open_channel("#talk", &[ann.principal()]);
    let replaced = MAX_ACCOUNT_CONVERSATIONS + 3;
    let all = 0..replaced;
    fill(&mut desk, &channel, &ann, Phase::Replaced, all).await?;
    let others = replaced..replaced + 2;
    fill(&mut desk, &channel, &ann, Phase::Open, others).await?;
    let known = desk.ask_as(&ann.phones[0], &Sync {}).await??;
    let (frozen, open): (Vec<_>, Vec<_>) = known.conversations.iter().partition(|one| one.frozen);
    assert_eq!(frozen.len(), MAX_ACCOUNT_CONVERSATIONS);
    assert_eq!(open.len(), 2);
    Ok(())
}
