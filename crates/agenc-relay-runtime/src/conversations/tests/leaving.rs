//! Leaving a channel, and coming back.
#![forbid(unsafe_code)]

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::policy::{Channel, JoinRule, Role};
use agenc_relay_conversations::service::{
    ClaimPackages, Commit, Fetch, Item, Leave, Notice, Standing, Sync,
};
use agenc_relay_domain::{AccountCommand, DirectMessagePolicy};
use agenc_relay_testkit::chats::{Heard, Phone};

use super::desk::{Desk, TestResult};
use super::people::{Member, direct, name_as, open_channel, policy};
use super::upkeep::state;
use super::*;

/// Has an admin change what the policy of a channel says.
async fn change(
    desk: &mut Desk,
    phone: &mut Phone,
    id: ConversationId,
    channel: &Channel,
) -> TestResult<Result<(), Failure>> {
    let edit = Edit {
        policy: Some(policy(channel.clone())),
        ..Edit::default()
    };
    let commit = phone.commit(id, edit, desk.now())?;
    let answer = desk.ask_as(phone, &commit).await?;
    match &answer {
        Ok(_) => drop(desk.catch_up(phone, id).await?),
        Err(_) => phone.discard(id),
    }
    Ok(answer.map(|_| ()))
}

/// Says whether a member lets others write to it.
async fn let_write(desk: &mut Desk, member: &Member, may_write: bool) -> TestResult {
    let user = desk.user_of(&member.phones[0])?;
    let setting = match may_write {
        true => DirectMessagePolicy::Allow,
        false => DirectMessagePolicy::Deny,
    };
    desk.set(user, || AccountCommand::DirectMessages(setting))
        .await
}

async fn is_listed(desk: &mut Desk, phone: &Phone) -> TestResult<bool> {
    let known = desk.ask_as(phone, &Sync {}).await??;
    Ok(!known.conversations.is_empty())
}

#[tokio::test]
async fn who_leaves_hears_nothing_more() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 2).await?;
    let channel = open_channel("#talk", &[ann.principal()]);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &policy(channel.clone())).await?;
    desk.add_to(phone, id, &mut bob).await?;
    desk.take_notices();

    // One device is enough, and the other one hears of it.
    let leave = Leave { conversation: id };
    assert_eq!(desk.ask_as(&bob.phones[0], &leave).await?, Ok(()));
    let other = desk.user_of(&bob.phones[1])?;
    assert_eq!(desk.take_notices()[&other], [Notice::Changed]);
    for phone in &mut bob.phones {
        assert!(!is_listed(&mut desk, phone).await?);
        let fetch = Fetch {
            conversation: id,
            after: phone.position(id),
        };
        let answer = desk.ask_as(phone, &fetch).await?;
        assert_eq!(answer, Err(Failure::NotFound));
        let message = phone.say(id, "bye", desk.now());
        let answer = desk.ask_as(phone, &message).await?;
        assert_eq!(answer, Err(Failure::Forbidden));
        let commit = phone.commit(id, Edit::default(), desk.now())?;
        let answer = desk.ask_as(phone, &commit).await?;
        assert_eq!(answer, Err(Failure::Forbidden));
        let answer = desk.ask_as(phone, &leave).await?;
        assert_eq!(answer, Err(Failure::NotFound));
    }

    // The others read it, and now they may remove the devices.
    let heard = desk.catch_up(phone, id).await?;
    assert_eq!(heard, [Heard::Left(bob.account())]);
    assert_eq!(phone.devices(id).len(), 3);
    let remove = bob.phones.iter().map(Phone::device).collect();
    let edit = Edit {
        remove,
        ..Edit::default()
    };
    desk.commit_as(phone, id, edit).await?;
    desk.check(true)
}

#[tokio::test]
async fn who_declines_gets_no_welcome() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let phone = &mut ann.phones[0];
    let channel = open_channel("#talk", &[phone.device().principal]);
    let id = desk.create(phone, &policy(channel)).await?;
    let edit = Edit {
        add: desk.claim(phone, id, &mut bob).await?,
        ..Edit::default()
    };
    desk.commit_as(phone, id, edit).await?;
    let other = &bob.phones[0];
    assert!(state(&mut desk, other, id).await?.welcome);
    desk.ask_as(other, &Leave { conversation: id }).await??;
    let answer = desk.download(other, id, Item::Welcome).await?;
    assert_eq!(answer, Err(Failure::NotFound));
    desk.check(true)
}

#[tokio::test]
async fn an_admin_leaves_only_if_there_is_another_one() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let principals = [ann.principal(), bob.principal()];
    let channel = policy(open_channel("#talk", &principals));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut ann.phones[1], id).await?;
    // Bob is an admin too, but he has not come yet.
    let leave = Leave { conversation: id };
    let answer = desk.ask_as(&ann.phones[0], &leave).await?;
    assert_eq!(answer, Err(Failure::Forbidden));
    desk.join(&mut bob.phones[0], id).await?;
    assert_eq!(desk.ask_as(&ann.phones[0], &leave).await?, Ok(()));
    let answer = desk.ask_as(&bob.phones[0], &leave).await?;
    assert_eq!(answer, Err(Failure::Forbidden));
    desk.check(false)
}

#[tokio::test]
async fn after_a_restore_an_admin_leaves_only_if_another_one_was_there() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let admins = [ann.principal(), bob.principal()];
    let mut channels = Vec::new();
    // Bob has not come to the first channel, and he has left the second one.
    for (name, comes, leaves) in [
        ("#one", false, false),
        ("#two", true, true),
        ("#three", true, false),
        ("#four", true, false),
    ] {
        let channel = policy(open_channel(name, &admins));
        let id = desk.create(&mut ann.phones[0], &channel).await?;
        channels.push(Leave { conversation: id });
        if comes {
            desk.join(&mut bob.phones[0], id).await?;
        }
        if leaves {
            let leave = Leave { conversation: id };
            desk.ask_as(&bob.phones[0], &leave).await??;
        }
    }
    desk.lose_bulk_rows().await?;
    desk.restart().await?;
    let phone = &ann.phones[0];
    desk.log_in(&phone.device(), "ann").await?;
    let forbidden = Err(Failure::Forbidden);
    assert_eq!(desk.ask_as(phone, &channels[0]).await?, forbidden);
    assert_eq!(desk.ask_as(phone, &channels[1]).await?, forbidden);
    assert_eq!(desk.ask_as(phone, &channels[2]).await?, Ok(()));
    // With his new root key Bob is nobody there.
    desk.renew_member(&mut bob, 20).await?;
    assert_eq!(desk.ask_as(phone, &channels[3]).await?, forbidden);
    desk.check(false)
}

#[tokio::test]
async fn a_direct_conversation_is_closed_and_not_left() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    let leave = Leave { conversation: id };
    let answer = desk.ask_as(&bob.phones[0], &leave).await?;
    let refused = Failure::invalid("a direct conversation is closed");
    assert_eq!(answer, Err(refused));
    Ok(())
}

#[tokio::test]
async fn who_has_left_is_asked_again() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut channel = open_channel("#talk", &[ann.principal()]);
    channel.join = JoinRule::Invited;
    let phone = &mut ann.phones[0];
    let without_bob = channel.clone();
    let id = desk.create(phone, &policy(channel.clone())).await?;
    desk.add_to(phone, id, &mut bob).await?;
    let leave = Leave { conversation: id };
    desk.ask_as(&bob.phones[0], &leave).await??;
    desk.catch_up(phone, id).await?;

    // Without his name his device goes too. Then he can be named again if he agrees.
    let done = change(&mut desk, phone, id, &without_bob).await?;
    assert_eq!(done, Ok(()));
    assert_eq!(phone.devices(id).len(), 1);
    name_as(&mut channel, bob.principal(), Role::Member);
    let_write(&mut desk, &bob, false).await?;
    let refused = change(&mut desk, phone, id, &channel).await?;
    assert_eq!(refused, Err(Failure::Forbidden));
    let_write(&mut desk, &bob, true).await?;
    let done = change(&mut desk, phone, id, &channel).await?;
    assert_eq!(done, Ok(()));
    let other = &mut bob.phones[0];
    let standing = state(&mut desk, other, id).await?.standing;
    assert_eq!(standing, Standing::Invited);

    // He declines, and then joins all the same.
    desk.ask_as(other, &leave).await??;
    assert!(!is_listed(&mut desk, other).await?);
    other.forget(id);
    desk.join(other, id).await?;
    let standing = state(&mut desk, other, id).await?.standing;
    assert_eq!(standing, Standing::Member);
    desk.check(true)
}

#[tokio::test]
async fn who_has_left_is_asked_also_while_a_device_is_still_there() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let phone = &mut ann.phones[0];
    let channel = open_channel("#talk", &[phone.device().principal]);
    let id = desk.create(phone, &policy(channel)).await?;
    desk.join(&mut bob.phones[0], id).await?;
    desk.catch_up(phone, id).await?;
    desk.add_phone(&mut bob).await?;
    let add = desk.claim(phone, id, &mut bob).await?;
    let leave = Leave { conversation: id };
    desk.ask_as(&bob.phones[0], &leave).await??;
    desk.catch_up(phone, id).await?;

    // His old phone is not removed yet, so that the new one is not the first of his.
    for (may_write, expected) in [(false, Err(Failure::Forbidden)), (true, Ok(()))] {
        let_write(&mut desk, &bob, may_write).await?;
        let edit = Edit {
            add: add.clone(),
            ..Edit::default()
        };
        let commit = phone.commit(id, edit, desk.now())?;
        desk.take_notices();
        let answer = desk.ask_as(phone, &commit).await?;
        assert_eq!(answer.map(|_| ()), expected);
        if !may_write {
            phone.discard(id);
        }
    }
    // The old phone reads the channel again, and hears of it.
    let old = desk.user_of(&bob.phones[0])?;
    assert_eq!(desk.take_notices()[&old], [Notice::Changed]);
    assert!(is_listed(&mut desk, &bob.phones[0]).await?);
    desk.check(true)
}

#[tokio::test]
async fn all_devices_hear_when_their_account_joins() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 3).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    let users = bob.phones.iter().map(|phone| desk.user_of(phone));
    let users: Vec<_> = users.collect::<Result<_, _>>()?;
    let changed = |users: &[UserId]| {
        let notices = users.iter().map(|user| (*user, vec![Notice::Changed]));
        notices.collect::<BTreeMap<_, _>>()
    };
    let of_bob = |desk: &mut Desk| {
        let mut notices = desk.take_notices();
        notices.retain(|user, _| users.contains(user));
        notices
    };

    // The others can join too as soon as the first one has. Later ones change nothing for them.
    desk.join(&mut bob.phones[0], id).await?;
    assert_eq!(of_bob(&mut desk), changed(&users[1..]));
    let standing = state(&mut desk, &bob.phones[1], id).await?.standing;
    assert_eq!(standing, Standing::Linked);
    desk.join(&mut bob.phones[1], id).await?;
    assert!(!of_bob(&mut desk).contains_key(&users[2]));

    // He leaves, and comes back with the third one: the first two read the channel again.
    let leave = Leave { conversation: id };
    desk.ask_as(&bob.phones[0], &leave).await??;
    of_bob(&mut desk);
    desk.join(&mut bob.phones[2], id).await?;
    assert_eq!(of_bob(&mut desk), changed(&users[..2]));
    for phone in &bob.phones {
        let standing = state(&mut desk, phone, id).await?.standing;
        assert_eq!(standing, Standing::Member);
    }
    desk.check(true)
}

#[tokio::test]
async fn a_name_brings_back_the_devices_that_are_still_there() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut channel = open_channel("#talk", &[ann.principal()]);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &policy(channel.clone())).await?;
    let other = &mut bob.phones[0];
    desk.join(other, id).await?;
    desk.catch_up(phone, id).await?;
    desk.ask_as(other, &Leave { conversation: id }).await??;
    desk.catch_up(phone, id).await?;
    assert!(!is_listed(&mut desk, other).await?);

    // Nobody has removed the device yet when an admin names him.
    name_as(&mut channel, bob.principal(), Role::Admin);
    let done = change(&mut desk, phone, id, &channel).await?;
    assert_eq!(done, Ok(()));
    let other = &mut bob.phones[0];
    let standing = state(&mut desk, other, id).await?.standing;
    assert_eq!(standing, Standing::Member);
    let heard = desk.catch_up(other, id).await?;
    assert_eq!(heard, [Heard::Left(bob.account()), Heard::Changed]);
    desk.check(true)
}

#[tokio::test]
async fn who_does_not_know_that_somebody_has_left_cannot_commit() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    let channel = open_channel("#talk", &[ann.principal()]);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &policy(channel)).await?;
    desk.join(&mut bob.phones[0], id).await?;
    desk.catch_up(phone, id).await?;
    let leave = Leave { conversation: id };
    desk.ask_as(&bob.phones[0], &leave).await??;

    let commit = phone.commit(id, Edit::default(), desk.now())?;
    let refused = desk.ask_as(phone, &commit).await?;
    assert_eq!(refused, Err(Failure::Stale { epoch: 1, head: 2 }));
    // Now it has read the entry. The epoch is still the same.
    let commit = Commit { after: 2, ..commit };
    assert!(desk.ask_as(phone, &commit).await?.is_ok());
    // A device that joins cannot know who has left.
    let join = desk.prepare_join(&mut eve.phones[0], id).await?;
    let join = Commit { after: 0, ..join };
    assert!(desk.ask_as(&eve.phones[0], &join).await?.is_ok());
    desk.check(true)
}

#[tokio::test]
async fn who_leaves_a_channel_that_stands_still_stays_away_from_the_next_one() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let cat = desk.add_member(3, 1).await?;
    let mut channel = open_channel("#talk", &[ann.principal()]);
    channel.join = JoinRule::Invited;
    for member in [&bob, &cat] {
        name_as(&mut channel, member.principal(), Role::Member);
    }
    let phone = &mut ann.phones[0];
    let old = desk.create(phone, &policy(channel.clone())).await?;
    desk.lose_bulk_rows().await?;
    desk.restart().await?;
    let own = desk.log_in(&phone.device(), "ann").await?;
    let left = desk.log_in(&bob.phones[0].device(), "bob").await?;
    let stays = desk.log_in(&cat.phones[0].device(), "cat").await?;
    let leave = Leave { conversation: old };
    desk.ask_as(&bob.phones[0], &leave).await??;

    // The admin does not know it and names him. He accepts messages from her, but he has left.
    let_write(&mut desk, &bob, true).await?;
    desk.take_notices();
    let id = desk.create(phone, &policy(channel.clone())).await?;
    let notices = desk.take_notices();
    assert!(matches!(notices[&own][..], [Notice::Entry { .. }]));
    assert_eq!(notices[&stays], [Notice::Changed]);
    assert!(!notices.contains_key(&left));
    assert!(!is_listed(&mut desk, &bob.phones[0]).await?);
    assert!(is_listed(&mut desk, &cat.phones[0]).await?);

    // The first entry says so, and she has to read it before she changes anything.
    let commit = phone.commit(id, Edit::default(), desk.now())?;
    let refused = desk.ask_as(phone, &commit).await?;
    assert_eq!(refused, Err(Failure::Stale { epoch: 0, head: 1 }));
    phone.discard(id);
    let heard = desk.catch_up(phone, id).await?;
    assert_eq!(heard, [Heard::Left(bob.account())]);
    let done = change(&mut desk, phone, id, &channel).await?;
    assert_eq!(done, Ok(()));
    assert!(!is_listed(&mut desk, &bob.phones[0]).await?);

    // He can still come back by himself, because the channel names him.
    desk.join(&mut bob.phones[0], id).await?;
    let standing = state(&mut desk, &bob.phones[0], id).await?.standing;
    assert_eq!(standing, Standing::Member);
    desk.check(true)
}

#[tokio::test]
async fn who_is_in_the_group_can_be_named_without_being_asked() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    let mut channel = open_channel("#talk", &[ann.principal()]);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &policy(channel.clone())).await?;
    for member in [&mut bob, &mut eve] {
        desk.join(&mut member.phones[0], id).await?;
        let_write(&mut desk, member, false).await?;
    }
    let leave = Leave { conversation: id };
    desk.ask_as(&eve.phones[0], &leave).await??;
    desk.catch_up(phone, id).await?;

    // From now on only invited people come in. Eve has left, though her phone is still there.
    channel.join = JoinRule::Invited;
    name_as(&mut channel, bob.principal(), Role::Member);
    let mut with_eve = channel.clone();
    name_as(&mut with_eve, eve.principal(), Role::Member);
    let refused = change(&mut desk, phone, id, &with_eve).await?;
    assert_eq!(refused, Err(Failure::Forbidden));
    let done = change(&mut desk, phone, id, &channel).await?;
    assert_eq!(done, Ok(()));
    desk.check(true)
}

#[tokio::test]
async fn who_took_part_before_is_not_asked_until_it_leaves() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let mut channel = open_channel("#talk", &[ann.principal()]);
    channel.join = JoinRule::Invited;
    let without_bob = channel.clone();
    name_as(&mut channel, bob.principal(), Role::Member);
    let phone = &mut ann.phones[0];
    desk.create(phone, &policy(channel.clone())).await?;

    for has_left in [false, true] {
        // A restored relay has lost the groups, so that the channel is replaced.
        desk.lose_bulk_rows().await?;
        desk.restart().await?;
        for (phone, nickname) in [(&*phone, "ann"), (&bob.phones[0], "bob")] {
            desk.log_in(&phone.device(), nickname).await?;
        }
        let_write(&mut desk, &bob, false).await?;
        let (id, create) = phone.create(&policy(channel.clone()), desk.now());
        let answer = desk.ask_as(phone, &create).await?;
        if has_left {
            assert_eq!(answer, Err(Failure::Forbidden));
            return desk.check(true);
        }
        assert_eq!(answer.map(|created| created.conversation), Ok(id));

        // His name comes and goes as the admin likes, but only until he declines.
        let claim = ClaimPackages {
            conversation: id,
            account: bob.account(),
        };
        for named in [&without_bob, &channel] {
            let done = change(&mut desk, phone, id, named).await?;
            assert_eq!(done, Ok(()));
            assert!(desk.ask_as(phone, &claim).await?.is_ok());
        }
        let leave = Leave { conversation: id };
        desk.ask_as(&bob.phones[0], &leave).await??;
        desk.catch_up(phone, id).await?;
        let done = change(&mut desk, phone, id, &without_bob).await?;
        assert_eq!(done, Ok(()));
        let refused = change(&mut desk, phone, id, &channel).await?;
        assert_eq!(refused, Err(Failure::Forbidden));
        let refused = desk.ask_as(phone, &claim).await?;
        assert_eq!(refused, Err(Failure::Forbidden));
    }
    Err("the second round ends the test".into())
}
