//! What the relay still knows when it starts again.
#![forbid(unsafe_code)]

use agenc_relay_conversations::service::{Acknowledge, Close, Item, Position, Sync};
use agenc_relay_storage::{BulkWrite, TableId};
use agenc_relay_testkit::chats::Phone;

use super::desk::{Desk, TestResult};
use super::people::{direct, open_channel, policy};
use super::upkeep::state;
use super::*;
use crate::conversations::rows::{DataKind, StateKey};
use crate::conversations::update::device_key;

/// Logs a phone in after a restart.
async fn log_in(desk: &mut Desk, phone: &Phone) -> TestResult {
    desk.log_in(&phone.device(), "back").await?;
    Ok(())
}

#[tokio::test]
async fn a_damaged_row_spoils_only_its_conversation() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let admin = [phone.device().principal];
    let mut ids = Vec::new();
    for name in ["#first", "#second", "#third"] {
        let channel = policy(open_channel(name, &admin));
        ids.push(desk.create(phone, &channel).await?);
    }
    let device = device_key(&phone.device());
    for key in [
        StateKey::Log(ids[0]),
        StateKey::Members(ids[1]),
        StateKey::Packages(device),
    ] {
        let row = BulkWrite::put(StateKey::TABLE, key.stored()?, b"damaged".to_vec())?;
        desk.write_row(row).await?;
    }
    desk.restart().await?;
    assert_eq!(desk.context()?.conversations().damaged_rows, 3);
    log_in(&mut desk, phone).await?;
    let mut frozen = Vec::new();
    for id in &ids {
        let state = state(&mut desk, phone, *id).await?;
        assert_eq!(state.epoch, 0);
        frozen.push(state.frozen);
    }
    assert_eq!(frozen, [true, true, false]);
    let known = desk.ask_as(phone, &Sync {}).await??;
    assert!(known.one_time == 0 && known.last_resort > 0);

    // The channels go on when an admin replaces them.
    let first = policy(open_channel("#first", &admin));
    let id = desk.create(phone, &first).await?;
    assert_ne!(id, ids[0]);
    assert!(!state(&mut desk, phone, id).await?.frozen);

    let told = desk.log_of("conversation_rows_damaged").await;
    assert_eq!(told.len(), 1);
    assert!(told[0].contains(" count=le_10 "), "{told:?}");
    Ok(())
}

#[tokio::test]
async fn older_members_that_somebody_has_put_back_do_not_count() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &talk).await?;
    let known = desk.context()?.conversations().get(id);
    let group = known.and_then(|one| one.group.as_ref());
    let alone = group.ok_or("no group")?.members.encode()?;
    desk.add_to(phone, id, &mut bob).await?;
    let key = StateKey::Members(id).stored()?;
    desk.write_row(BulkWrite::put(StateKey::TABLE, key, alone)?)
        .await?;
    desk.restart().await?;
    log_in(&mut desk, phone).await?;
    assert!(state(&mut desk, phone, id).await?.frozen);
    Ok(())
}

#[tokio::test]
async fn who_has_read_what_can_be_lost() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &talk).await?;
    let message = phone.say(id, "hello", desk.now());
    desk.ask_as(phone, &message).await??;
    let acknowledge = Acknowledge {
        positions: vec![Position {
            conversation: id,
            sequence: 1,
        }],
    };
    // It is stored only with the next sweep.
    desk.ask_as(phone, &acknowledge).await??;
    desk.restart().await?;
    log_in(&mut desk, phone).await?;
    desk.sweep_all().await?;
    assert_eq!(state(&mut desk, phone, id).await?.first, 1);
    desk.ask_as(phone, &acknowledge).await??;
    desk.sweep().await?;
    assert_eq!(state(&mut desk, phone, id).await?.first, 2);
    desk.restart().await?;
    log_in(&mut desk, phone).await?;
    assert_eq!(state(&mut desk, phone, id).await?.first, 2);
    desk.check(false)
}

#[tokio::test]
async fn a_conversation_that_is_over_stays_over() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let channel = policy(open_channel("#talk", &[phone.device().principal]));
    let (id, create) = phone.create(&channel, desk.now());
    desk.ask_as(phone, &create).await??;
    desk.write_entries(id, 1_500, 100).await?;
    desk.post_as(phone, Close { conversation: id })?;
    while !desk.is_storing()? {
        assert!(desk.step().await?);
    }
    desk.commit().await?;
    let rows = desk.keys(TableId::ConversationData)?.len();
    assert_eq!(rows, 1_501);

    desk.restart().await?;
    log_in(&mut desk, phone).await?;
    let known = desk.context()?.conversations();
    assert!(known.get(id).is_none() && known.channel("#talk").is_none());
    assert!(known.is_closing(id));
    // The name is free, but its ID not yet.
    desk.create(phone, &channel).await?;
    desk.settle().await?;
    assert!(!desk.context()?.conversations().is_closing(id));
    desk.check(false)
}

#[tokio::test]
async fn a_replaced_conversation_without_entries_is_over() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let first = desk.create(phone, &talk).await?;
    let message = phone.say(first, "hello", desk.now());
    desk.ask_as(phone, &message).await??;
    desk.lose(first, DataKind::Group, 0).await?;
    let group = desk.download(phone, first, Item::Group).await?;
    assert_eq!(group, Err(Failure::Unavailable));
    let second = desk.create(phone, &talk).await?;
    for lost in [false, true] {
        if lost {
            desk.lose_bulk_rows().await?;
        }
        desk.restart().await?;
        let known = desk.context()?.conversations();
        assert_eq!(known.get(first).is_none(), lost);
        assert!(known.get(second).is_some());
    }
    Ok(())
}

#[tokio::test]
async fn after_a_restore_every_conversation_is_replaced() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    desk.add_to(&mut ann.phones[0], id, &mut bob).await?;
    // A backup does not have the larger rows.
    desk.lose_bulk_rows().await?;
    desk.restart().await?;
    let phone = &mut ann.phones[0];
    log_in(&mut desk, phone).await?;
    let state = state(&mut desk, phone, id).await?;
    assert!(state.frozen);
    assert_eq!((state.epoch, state.head, state.first), (0, 0, 0));
    let known = desk.ask_as(phone, &Sync {}).await??;
    assert!(known.one_time == 0 && known.last_resort > 0);

    let message = phone.say(id, "hello", desk.now());
    assert_eq!(desk.ask_as(phone, &message).await?, Err(Failure::Frozen));
    let next = desk.create(phone, &talk).await?;
    let other = &bob.phones[0];
    desk.log_in(&other.device(), "bob").await?;
    // Bob's package of last resort is still there.
    desk.add_to(phone, next, &mut bob).await?;
    desk.sweep_all().await?;
    assert!(desk.context()?.conversations().get(id).is_none());
    desk.check(false)
}
