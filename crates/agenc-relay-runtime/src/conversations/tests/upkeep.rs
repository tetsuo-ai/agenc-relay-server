//! What the relay deletes by itself, and how it goes on without a row that it cannot read.
#![forbid(unsafe_code)]

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::limits::{KEY_PACKAGE_SECONDS, MAX_ONE_TIME_PACKAGES};
use agenc_relay_conversations::service::{
    Acknowledge, ClaimPackages, Close, ConversationState, Fetch, FindChannel, GetRosters, Item,
    Known, Leave, Notice, Operation as _, Position, PutPackages, PutRoster, Sync,
};
use agenc_relay_storage::TableId;
use agenc_relay_testkit::chats::{Heard, Phone};

use super::desk::{Desk, Stuck, TestResult};
use super::people::{Member, direct, open_channel, policy};
use super::*;
use crate::conversations::rows::{DataKind, DeviceKey, last_resort_key};
use crate::conversations::state::KeepLimits;
use crate::conversations::update::device_key;
use crate::state_core::durable::RecordWrite;
use crate::test_support::TEST_CONVERSATION_LIMITS;

const DAY: u64 = 24 * 60 * 60;
/// How many entries the channels of [`three_channels`] have. One entry has about 1,000 bytes.
const ENTRIES: [u64; 3] = [1_500, 1_400, 500];

/// Two people with one phone each in a direct conversation.
pub(super) async fn two_people(desk: &mut Desk) -> TestResult<(Member, Member, ConversationId)> {
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    desk.add_to(&mut ann.phones[0], id, &mut bob).await?;
    Ok((ann, bob, id))
}

pub(super) async fn say(desk: &mut Desk, phone: &mut Phone, id: ConversationId) -> TestResult<u64> {
    let message = phone.say(id, "hello", desk.now());
    Ok(desk.ask_as(phone, &message).await??.sequence)
}

/// Says that a device has read everything up to here.
async fn acknowledge(
    desk: &mut Desk,
    phone: &Phone,
    conversation: ConversationId,
    sequence: u64,
) -> TestResult {
    let position = Position {
        conversation,
        sequence,
    };
    let positions = vec![position];
    Ok(desk.ask_as(phone, &Acknowledge { positions }).await??)
}

/// What the relay tells a device about one of its conversations.
pub(super) async fn state(
    desk: &mut Desk,
    phone: &Phone,
    id: ConversationId,
) -> TestResult<ConversationState> {
    let mut all = desk.ask_as(phone, &Sync {}).await??.conversations;
    all.retain(|one| one.conversation == id);
    Ok(all.pop().ok_or("the conversation is not there")?)
}

/// How many entries of logs the relay has, and how many other large rows of conversations.
pub(super) fn rows(desk: &Desk) -> TestResult<(usize, usize)> {
    let keys = desk.keys(TableId::ConversationData)?;
    let entries = keys.iter().filter(|key| key[32] == DataKind::Entry as u8);
    let entries = entries.count();
    Ok((entries, keys.len() - entries))
}

#[tokio::test]
async fn what_everybody_has_read_is_deleted() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, bob, id) = two_people(&mut desk).await?;
    let mut last = 0;
    for _ in 0..3 {
        last = say(&mut desk, &mut ann.phones[0], id).await?;
    }
    acknowledge(&mut desk, &ann.phones[0], id, last).await?;
    desk.sweep().await?;
    // One that comes late changes nothing.
    acknowledge(&mut desk, &ann.phones[0], id, 1).await?;
    // Bob has only read the commit with which he was added.
    acknowledge(&mut desk, &bob.phones[0], id, 1).await?;
    desk.sweep().await?;
    assert_eq!(rows(&desk)?, (3, 1));
    assert_eq!(state(&mut desk, &ann.phones[0], id).await?.first, 2);
    acknowledge(&mut desk, &bob.phones[0], id, last).await?;
    desk.sweep().await?;
    assert_eq!(rows(&desk)?, (0, 1));
    desk.check(false)
}

#[tokio::test]
async fn entries_get_old() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, mut bob, id) = two_people(&mut desk).await?;
    let last = say(&mut desk, &mut ann.phones[0], id).await?;
    // Bob has not acknowledged anything, so his Welcome is still there too.
    desk.wait(DAY - 1)?;
    desk.sweep_all().await?;
    assert_eq!(rows(&desk)?, (2, 2));

    // The clock of the machine jumps. Nothing is deleted because of that.
    let now = desk.now() / 1_000;
    let context = desk.context()?;
    context.set_untrusted_wall_for_test(Some(now + 30 * DAY));
    desk.sweep_all().await?;
    assert_eq!(rows(&desk)?, (2, 2));

    desk.wait(DAY / 32 + 2)?;
    desk.sweep_all().await?;
    assert_eq!(rows(&desk)?, (0, 1));
    let state = state(&mut desk, &bob.phones[0], id).await?;
    assert_eq!((state.head, state.first), (last, last + 1));
    // Bob has not read them. He joins again and finds a gap.
    let phone = &mut bob.phones[0];
    let fetch = Fetch {
        conversation: id,
        after: phone.position(id),
    };
    let trimmed = Failure::Trimmed { first: last + 1 };
    assert_eq!(desk.ask_as(phone, &fetch).await?, Err(trimmed));
    phone.forget(id);
    desk.join(phone, id).await?;
    let heard = desk.catch_up(&mut ann.phones[0], id).await;
    assert!(heard.is_err());
    desk.check(false)
}

#[tokio::test]
async fn a_large_conversation_is_deleted_bit_by_bit() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let channel = policy(open_channel("#talk", &[phone.device().principal]));
    let (id, create) = phone.create(&channel, desk.now());
    desk.ask_as(phone, &create).await??;
    desk.write_entries(id, 2_500, 100).await?;
    assert_eq!(rows(&desk)?, (2_500, 1));

    desk.post_as(phone, Close { conversation: id })?;
    while !desk.is_storing()? {
        assert!(desk.step().await?);
    }
    desk.commit().await?;
    let known = desk.context()?.conversations();
    assert!(known.get(id).is_none() && known.channel("#talk").is_none());
    desk.take_answers();
    // Until all rows are gone, its ID cannot be used again.
    let number = desk.post_as(phone, create.clone())?;
    let mut left = Vec::new();
    while desk.service.jobs.is_empty() {
        assert!(desk.step().await?);
        left.push(rows(&desk)?.0);
    }
    desk.finish_work().await?;
    let busy = Failure::Busy { retry_after: 1_000 };
    assert_eq!(desk.take_answers(), [(number, busy.encode()?)]);
    while desk.step().await? {
        left.push(rows(&desk)?.0);
    }
    left.dedup();
    assert_eq!(left, [2_500, 1_476, 452, 0]);
    desk.check(false)?;
    desk.ask_as(phone, &create).await??;
    desk.check(false)
}

#[tokio::test]
async fn requests_and_the_upkeep_take_turns() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let admin = [phone.device().principal];
    let old = policy(open_channel("#old", &admin));
    let old = desk.create(phone, &old).await?;
    desk.write_entries(old, 2_500, 100).await?;
    let new = policy(open_channel("#new", &admin));
    let new = desk.create(phone, &new).await?;

    desk.post_as(phone, Close { conversation: old })?;
    for _ in 0..7 {
        let message = phone.say(new, "hello", desk.now());
        desk.post_as(phone, message)?;
    }
    while desk.context()?.conversations().get(old).is_some() {
        assert!(desk.step().await?);
    }
    while desk.context()?.conversations().is_closing(old) {
        assert!(desk.step().await?);
    }
    let answered = desk.take_answers().len();
    assert!((3..8).contains(&answered), "{answered} answers");
    Ok(())
}

#[tokio::test]
async fn without_a_clock_nothing_new_is_stored() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, mut bob, id) = two_people(&mut desk).await?;
    let eve = desk.add_member(3, 1).await?;
    let now = desk.now();
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let channel = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut bob.phones[0], channel).await?;
    let user = desk.user_of(&ann.phones[0])?;
    let roster = ann.person.sign_roster(&ann.phones, now + 1);
    let talk = direct(&ann, &eve);
    let phone = &mut ann.phones[0];
    let requests: [Request; 6] = [
        phone.create(&talk, now).1.into(),
        phone.commit(id, Edit::default(), now)?.into(),
        phone.say(id, "hello", now).into(),
        phone.packages(1, false, now).into(),
        PutRoster {
            roster: roster.as_bytes().to_vec(),
            replaces: 0,
            approved: None,
        }
        .into(),
        ClaimPackages {
            conversation: channel,
            account: eve.account(),
        }
        .into(),
    ];
    let context = desk.context()?;
    context.set_untrusted_wall_for_test(None);
    let known = desk.snapshot()?;
    for request in &requests {
        let answer = desk.ask_bytes(user, &request.encode()?).await?;
        assert_eq!(answer, Failure::Unavailable.encode()?, "{request:?}");
    }
    assert!(desk.snapshot()? == known);

    // The others work.
    let account = eve.account();
    let accounts = vec![Known { account, known: 0 }];
    assert!(desk.ask(user, &GetRosters { accounts }).await?.is_ok());
    let name = "#talk".to_owned();
    assert!(desk.ask(user, &FindChannel { name }).await?.is_ok());
    assert_eq!(state(&mut desk, &bob.phones[0], id).await?.head, 1);
    let phone = &mut bob.phones[0];
    acknowledge(&mut desk, phone, id, 1).await?;
    assert!(desk.download(phone, id, Item::Group).await?.is_ok());
    let leave = Leave {
        conversation: channel,
    };
    assert_eq!(desk.ask_as(phone, &leave).await?, Ok(()));
    let close = Close { conversation: id };
    assert_eq!(desk.ask_as(phone, &close).await?, Ok(()));
    desk.sweep_all().await?;
    desk.check(false)?;

    desk.wait(1)?;
    assert!(desk.ask_bytes(user, &requests[0].encode()?).await?[0] == 0);
    Ok(())
}

#[tokio::test]
async fn an_entry_that_cannot_be_read_is_skipped() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, mut bob, id) = two_people(&mut desk).await?;
    for _ in 0..3 {
        say(&mut desk, &mut ann.phones[0], id).await?;
    }
    desk.lose(id, DataKind::Entry, 3).await?;
    let phone = &mut bob.phones[0];
    let fetch = |after| Fetch {
        conversation: id,
        after,
    };
    let fetched = desk.ask_as(phone, &fetch(1)).await??;
    let numbers: Vec<_> = fetched.entries.iter().map(|entry| entry.sequence).collect();
    assert_eq!(numbers, [2]);
    let trimmed = Err(Failure::Trimmed { first: 4 });
    assert_eq!(desk.ask_as(phone, &fetch(2)).await?, trimmed);
    // From then on nobody gets what comes before.
    assert_eq!(state(&mut desk, phone, id).await?.first, 4);
    assert_eq!(desk.ask_as(phone, &fetch(1)).await?, trimmed);
    assert_eq!(rows(&desk)?, (1, 1));
    phone.forget(id);
    desk.join(phone, id).await?;
    desk.check(false)
}

#[tokio::test]
async fn a_replaced_conversation_is_over_without_its_last_entry() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, bob, id) = two_people(&mut desk).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let last = say(&mut desk, phone, id).await?;
    desk.lose(id, DataKind::Group, 1).await?;
    let group = desk.download(phone, id, Item::Group).await?;
    assert_eq!(group, Err(Failure::Unavailable));
    desk.create(phone, &talk).await?;
    let other = &bob.phones[0];
    assert_eq!(state(&mut desk, other, id).await?.head, last);

    desk.lose(id, DataKind::Entry, last).await?;
    let fetch = Fetch {
        conversation: id,
        after: last - 1,
    };
    desk.post_as(other, fetch)?;
    loop {
        let known = desk.context()?.conversations().get(id);
        let log = known.and_then(|one| one.log()).ok_or("it is over")?;
        if log.is_empty() {
            break;
        }
        assert!(desk.step().await?, "the entry is still there");
    }
    // Before the relay forgets the conversation, somebody asks what there is.
    let number = desk.post_as(phone, Sync {})?;
    desk.settle().await?;
    let answers = desk.take_answers();
    let [(_, fetched), (last_number, known)] = &answers[..] else {
        return Err("not two answers".into());
    };
    let trimmed = Failure::Trimmed { first: last + 1 };
    assert_eq!(Fetch::decode_answer(fetched)?, Err(trimmed));
    assert_eq!(*last_number, number);
    let known = Sync::decode_answer(known)??.conversations;
    assert!(known.iter().all(|one| one.conversation != id));
    assert!(desk.context()?.conversations().get(id).is_none());
    desk.check(false)
}

#[tokio::test]
async fn a_conversation_without_entries_is_over_when_it_is_replaced() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, bob, id) = two_people(&mut desk).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let last = say(&mut desk, phone, id).await?;
    let other = &bob.phones[0];
    for reader in [&*phone, other] {
        acknowledge(&mut desk, reader, id, last).await?;
    }
    desk.sweep().await?;
    desk.lose(id, DataKind::Group, 1).await?;
    let group = desk.download(phone, id, Item::Group).await?;
    assert_eq!(group, Err(Failure::Unavailable));
    assert!(state(&mut desk, other, id).await?.frozen);

    desk.create(phone, &talk).await?;
    assert!(desk.context()?.conversations().get(id).is_none());
    desk.check(false)
}

#[tokio::test]
async fn a_conversation_without_its_group_has_to_be_replaced() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, mut bob, id) = two_people(&mut desk).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    desk.lose(id, DataKind::Group, 1).await?;
    desk.take_notices();
    let commit = phone.commit(id, Edit::default(), desk.now())?;
    let answer = desk.ask_as(phone, &commit).await?;
    assert_eq!(answer, Err(Failure::Unavailable));
    let told = desk.take_notices();
    let users = [desk.user_of(phone)?, desk.user_of(&bob.phones[0])?];
    assert_eq!(told.len(), 2);
    assert!(users.iter().all(|user| told[user] == [Notice::Changed]));
    assert!(state(&mut desk, phone, id).await?.frozen);
    assert_eq!(desk.ask_as(phone, &commit).await?, Err(Failure::Frozen));

    // Then another one takes its place. What was in the log can still be read.
    desk.create(phone, &talk).await?;
    assert_eq!(desk.catch_up(&mut bob.phones[0], id).await?, []);
    Ok(())
}

#[tokio::test]
async fn nothing_new_gets_into_a_frozen_conversation() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, mut bob, id) = two_people(&mut desk).await?;
    desk.add_phone(&mut bob).await?;
    let phone = &mut ann.phones[0];
    let last = say(&mut desk, phone, id).await?;
    desk.lose(id, DataKind::Group, 1).await?;
    let group = desk.download(phone, id, Item::Group).await?;
    assert_eq!(group, Err(Failure::Unavailable));
    let group = desk.download(phone, id, Item::Group).await?;
    assert_eq!(group, Err(Failure::Frozen));
    let claim = ClaimPackages {
        conversation: id,
        account: bob.account(),
    };
    assert_eq!(desk.ask_as(phone, &claim).await?, Err(Failure::Frozen));

    // Bob gives up the device that is in the group. Nobody is told in the log.
    let known = state(&mut desk, phone, id).await?;
    assert_eq!((known.head, known.first, known.frozen), (last, 1, true));
    let roster = bob.person.sign_roster(&bob.phones[1..], desk.now());
    desk.install(&roster).await?;
    assert_eq!(state(&mut desk, phone, id).await?, known);

    // When everybody has read the rest, only its place is left.
    acknowledge(&mut desk, phone, id, last).await?;
    desk.sweep().await?;
    let known = state(&mut desk, phone, id).await?;
    assert_eq!((known.epoch, known.head, known.first), (0, 0, 0));
    assert!(known.frozen);
    desk.check(false)
}

#[tokio::test]
async fn without_its_welcome_a_device_joins_by_itself() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &talk).await?;
    let edit = Edit {
        add: desk.claim(phone, id, &mut bob).await?,
        ..Edit::default()
    };
    desk.commit_as(phone, id, edit).await?;
    let other = &mut bob.phones[0];
    assert!(state(&mut desk, other, id).await?.welcome);
    desk.lose(id, DataKind::Welcome, 1).await?;
    let answer = desk.download(other, id, Item::Welcome).await?;
    assert_eq!(answer, Err(Failure::Unavailable));
    assert!(!state(&mut desk, other, id).await?.welcome);
    let answer = desk.download(other, id, Item::Welcome).await?;
    assert_eq!(answer, Err(Failure::NotFound));
    assert_eq!(rows(&desk)?, (1, 1));
    desk.join(other, id).await?;
    let heard = desk.catch_up(phone, id).await?;
    assert_eq!(heard, [Heard::Changed]);
    desk.check(false)
}

#[tokio::test]
async fn what_is_not_deleted_now_is_deleted_with_the_next_sweep() -> TestResult {
    let mut desk = Desk::new()?;
    let (ann, bob, id) = two_people(&mut desk).await?;
    for phone in ann.phones.iter().chain(&bob.phones) {
        acknowledge(&mut desk, phone, id, 1).await?;
    }
    desk.service.timer_fired(desk.fixture.context_mut()?);
    while !desk.is_storing()? {
        assert!(desk.step().await?);
    }
    desk.reject(StorageError::QueueFull)?;
    desk.wait(1)?;
    desk.settle().await?;
    assert_eq!(rows(&desk)?.0, 1);
    desk.sweep().await?;
    assert_eq!(rows(&desk)?.0, 0);
    desk.check(false)
}

/// Three channels, sorted by their IDs.
async fn three_channels(desk: &mut Desk) -> TestResult<(Member, Vec<ConversationId>)> {
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let admin = [phone.device().principal];
    let mut ids = Vec::new();
    for name in ["#one", "#two", "#three"] {
        let channel = policy(open_channel(name, &admin));
        ids.push(desk.create(phone, &channel).await?);
    }
    ids.sort_unstable();
    for (id, entries) in ids.iter().zip(ENTRIES) {
        desk.write_entries(*id, usize::try_from(entries)?, 1_000)
            .await?;
    }
    Ok((ann, ids))
}

/// Lets a minute pass.
async fn pass_a_minute(desk: &mut Desk) -> TestResult {
    desk.sweep().await?;
    for _ in 0..60 {
        desk.wait(1)?;
        desk.settle().await?;
    }
    Ok(())
}

/// How many entries the relay has of each conversation.
fn entries(desk: &mut Desk, ids: &[ConversationId]) -> TestResult<Vec<u64>> {
    let known = desk.context()?.conversations();
    let logs = ids.iter().map(|id| known.get(*id)?.log());
    let entries = logs.map(|log| log.map_or(0, |log| log.head() + 1 - log.first()));
    Ok(entries.collect())
}

/// Its rows may be in a damaged page. The next two tests show the same for other work.
#[tokio::test]
async fn others_get_old_beside_a_conversation_that_storage_does_not_change() -> TestResult {
    let mut desk = Desk::new()?;
    let (_ann, ids) = three_channels(&mut desk).await?;
    desk.stuck = Some(Stuck::Conversation(ids[1]));
    desk.wait(32 * DAY)?;
    for _ in 0..60 {
        pass_a_minute(&mut desk).await?;
    }
    assert_eq!(entries(&mut desk, &ids)?, [0, ENTRIES[1], 0]);
    desk.stuck = None;
    pass_a_minute(&mut desk).await?;
    assert_eq!(entries(&mut desk, &ids)?, [0; 3]);
    desk.check(false)
}

#[tokio::test]
async fn others_make_room_beside_a_conversation_that_storage_does_not_change() -> TestResult {
    // It takes several batches, or one if storage would take it.
    for excess in [600_000, 100_000] {
        let mut desk = Desk::new()?;
        let (_ann, ids) = three_channels(&mut desk).await?;
        let total = desk.context()?.conversations().bytes() - excess;
        desk.set_limits(KeepLimits {
            total,
            ..TEST_CONVERSATION_LIMITS
        })?;
        desk.stuck = Some(Stuck::Conversation(ids[0]));
        pass_a_minute(&mut desk).await?;
        assert_eq!(entries(&mut desk, &ids)?[0], ENTRIES[0]);
        assert!(desk.context()?.conversations().bytes() <= total);
        desk.check(false)?;
    }
    Ok(())
}

#[tokio::test]
async fn others_end_beside_a_conversation_that_storage_does_not_change() -> TestResult {
    let mut desk = Desk::new()?;
    let (ann, ids) = three_channels(&mut desk).await?;
    let phone = &ann.phones[0];
    let close = |conversation| Close { conversation };
    desk.post_as(phone, close(ids[0]))?;
    while desk.context()?.conversations().get(ids[0]).is_some() {
        assert!(desk.step().await?);
    }
    desk.stuck = Some(Stuck::Conversation(ids[0]));
    for id in &ids[1..] {
        desk.ask_as(phone, &close(*id)).await??;
    }
    pass_a_minute(&mut desk).await?;
    assert_eq!(rows(&desk)?, (1_500, 1));
    desk.stuck = None;
    pass_a_minute(&mut desk).await?;
    assert_eq!(rows(&desk)?, (0, 0));
    desk.check(false)
}

/// Every message makes it too large again.
#[tokio::test]
async fn others_get_shorter_beside_a_busy_conversation_that_storage_does_not_change() -> TestResult
{
    let mut desk = Desk::new()?;
    let (mut ann, ids) = three_channels(&mut desk).await?;
    desk.stuck = Some(Stuck::Conversation(ids[0]));
    let conversation = 1_000_000;
    desk.set_limits(KeepLimits {
        conversation,
        ..TEST_CONVERSATION_LIMITS
    })?;
    for _ in 0..10 {
        say(&mut desk, &mut ann.phones[0], ids[0]).await?;
        desk.wait(1)?;
    }
    let known = desk.context()?.conversations();
    let is_large = ids.iter().map(|id| {
        let log = known.get(*id).and_then(|one| one.log());
        log.is_some_and(|log| log.bytes() > conversation)
    });
    assert_eq!(is_large.collect::<Vec<_>>(), [true, false, false]);
    desk.check(false)
}

/// Ann writes something into each of her channels and reads it. Returns how many batches the relay
/// needs to delete all of that.
async fn batches_for(
    desk: &mut Desk,
    ann: &mut Member,
    ids: &[ConversationId],
) -> TestResult<usize> {
    for id in ids {
        let last = say(desk, &mut ann.phones[0], *id).await?;
        acknowledge(desk, &ann.phones[0], *id, last).await?;
    }
    desk.service.timer_fired(desk.fixture.context_mut()?);
    let mut batches = 0;
    while desk.step().await? {
        batches += usize::from(desk.is_storing()?);
    }
    Ok(batches)
}

#[tokio::test]
async fn one_batch_changes_several_conversations() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut ids = Vec::new();
    for name in ["#one", "#two", "#three"] {
        let channel = policy(open_channel(name, &[ann.principal()]));
        ids.push(desk.create(&mut ann.phones[0], &channel).await?);
    }
    desk.sweep_all().await?;
    assert_eq!(batches_for(&mut desk, &mut ann, &ids).await?, 1);

    // After a refusal they come one by one, but only until the next sweep.
    desk.stuck = Some(Stuck::Conversation(ids[0]));
    assert_eq!(batches_for(&mut desk, &mut ann, &ids).await?, 1);
    pass_a_minute(&mut desk).await?;
    desk.stuck = None;
    assert_eq!(batches_for(&mut desk, &mut ann, &ids).await?, 1);
    assert_eq!(rows(&desk)?, (0, 3));
    desk.check(false)
}

#[tokio::test]
async fn while_the_relay_stops_the_upkeep_rests() -> TestResult {
    let mut desk = Desk::new()?;
    let (_ann, ids) = three_channels(&mut desk).await?;
    desk.wait(32 * DAY)?;
    desk.context()?.quiesce_for_test();
    desk.service.timer_fired(desk.fixture.context_mut()?);
    assert!(desk.step().await?);
    assert!(!desk.step().await?, "it tries again and again");
    assert_eq!(entries(&mut desk, &ids)?, ENTRIES);
    Ok(())
}

#[tokio::test]
async fn the_largest_conversations_make_room_for_the_others() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let admin = [phone.device().principal];
    let mut ids = Vec::new();
    for (name, entries) in [("#large", 3_000), ("#small", 100), ("#medium", 2_000)] {
        let channel = policy(open_channel(name, &admin));
        let id = desk.create(phone, &channel).await?;
        desk.write_entries(id, entries, 1_000).await?;
        ids.push(id);
    }
    let bytes = desk.context()?.conversations().bytes();
    let total = bytes - 2_000_000;
    desk.set_limits(KeepLimits {
        total,
        ..TEST_CONVERSATION_LIMITS
    })?;
    desk.sweep().await?;
    let known = desk.context()?.conversations();
    let bytes = known.bytes();
    assert!(bytes <= total && bytes > total - 200_000, "{bytes} {total}");
    let left: Vec<_> = ids
        .iter()
        .map(|id| {
            let log = known.get(*id).and_then(|one| one.log());
            log.map_or(0, |log| log.head() + 1 - log.first())
        })
        .collect();
    // The two large ones are about as large as each other now.
    assert!(left[0].abs_diff(left[2]) < 400, "{left:?}");
    assert_eq!(left[1], 100);

    // One conversation has a limit too. A new one does not wait for the next look at everything.
    desk.set_limits(KeepLimits {
        conversation: 500_000,
        ..TEST_CONVERSATION_LIMITS
    })?;
    desk.settle().await?;
    for id in ids {
        let known = desk.context()?.conversations();
        let log = known.get(id).and_then(|one| one.log()).ok_or("no log")?;
        assert!(log.bytes() <= 500_000);
        assert!(log.head() + 1 - log.first() >= 100);
    }
    desk.check(false)
}

#[tokio::test]
async fn an_old_key_package_is_not_handed_out() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &talk).await?;
    let claim = ClaimPackages {
        conversation: id,
        account: bob.account(),
    };
    let other = &mut bob.phones[0];
    let known = desk.ask_as(other, &Sync {}).await??;
    assert_eq!(known.one_time, 1);
    desk.wait(known.last_resort - desk.now() / 1_000 - 1)?;
    assert_eq!(desk.ask_as(other, &Sync {}).await??, known);

    // They are too old before the relay gets round to deleting them.
    desk.wait(1)?;
    let known = desk.ask_as(other, &Sync {}).await??;
    assert_eq!((known.one_time, known.last_resort), (0, 0));
    let claimed = desk.ask_as(phone, &claim).await??;
    assert_eq!(claimed.packages, []);
    let packages = other.packages(0, true, desk.now());
    desk.ask_as(other, &packages).await??;
    let claimed = desk.ask_as(phone, &claim).await??;
    assert_eq!(claimed.packages[0].package.0, packages.last_resort);

    // Old ones do not take the place of new ones either.
    for _ in 0..2 {
        let packages = other.packages(MAX_ONE_TIME_PACKAGES, false, desk.now());
        assert_eq!(desk.ask_as(other, &packages).await?, Ok(()));
        let known = desk.ask_as(other, &Sync {}).await??;
        assert_eq!(usize::from(known.one_time), MAX_ONE_TIME_PACKAGES);
        desk.wait(84 * DAY)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_last_resort_that_cannot_be_read_is_forgotten() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &talk).await?;
    let other = &bob.phones[0];
    let mut update = Update::default();
    let key = last_resort_key(device_key(&other.device()))?;
    let damaged = b"damaged".to_vec();
    update.put_record(RecordWrite::put(TableId::KeyPackage, key, damaged)?);
    let change = Change {
        update,
        ..Change::default()
    };
    stage(desk.context()?, change).map_err(|refused| format!("refused: {refused:?}"))?;
    desk.commit().await?;

    let claim = ClaimPackages {
        conversation: id,
        account: bob.account(),
    };
    for count in [1, 0] {
        let known = desk.ask_as(other, &Sync {}).await??;
        assert!(known.last_resort > 0);
        let claimed = desk.ask_as(phone, &claim).await??;
        assert_eq!(claimed.packages.len(), count);
    }
    // The device hears that it has to bring another one.
    let known = desk.ask_as(other, &Sync {}).await??;
    assert_eq!((known.one_time, known.last_resort), (0, 0));
    desk.check(false)
}

#[tokio::test]
async fn every_key_package_has_its_own_end() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let first = desk.ask_as(phone, &Sync {}).await??;
    let one_time = phone.packages(2, false, desk.now()).one_time;
    desk.wait(DAY)?;
    let packages = PutPackages {
        one_time,
        ..phone.packages(0, true, desk.now())
    };
    desk.ask_as(phone, &packages).await??;
    let end = first.last_resort + DAY;
    let known = desk.ask_as(phone, &Sync {}).await??;
    assert_eq!((known.one_time, known.last_resort), (3, end));

    desk.wait(first.last_resort - desk.now() / 1_000)?;
    let known = desk.ask_as(phone, &Sync {}).await??;
    assert_eq!((known.one_time, known.last_resort), (0, end));
    Ok(())
}

#[tokio::test]
async fn key_packages_get_old() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let account = ann.account();
    let tables = [TableId::KeyPackage, TableId::OneTimeKeyPackage];
    let count = |desk: &Desk| -> TestResult<Vec<usize>> {
        let keys = tables.map(|table| desk.keys(table).map(|keys| keys.len()));
        keys.into_iter().collect()
    };
    assert_eq!(count(&desk)?, [1, 1]);
    desk.wait(KEY_PACKAGE_SECONDS / 2)?;
    desk.sweep_all().await?;
    assert_eq!(count(&desk)?, [1, 1]);
    desk.wait(KEY_PACKAGE_SECONDS / 2)?;
    desk.sweep_all().await?;
    assert_eq!(count(&desk)?, [0, 0]);
    let known = desk.context()?.conversations();
    assert_eq!(known.packages_of(account).count(), 0);
    desk.check(false)
}

/// The devices that have key packages.
fn with_packages(desk: &mut Desk) -> TestResult<Vec<DeviceKey>> {
    let devices = desk.context()?.conversations().packages_after(None);
    Ok(devices.map(|(device, _)| device).collect())
}

#[tokio::test]
async fn others_lose_old_key_packages_beside_a_device_that_storage_does_not_change() -> TestResult {
    let mut desk = Desk::new()?;
    for seed in 1..=3 {
        desk.add_member(seed, 1).await?;
    }
    let devices = with_packages(&mut desk)?;
    desk.wait(KEY_PACKAGE_SECONDS)?;
    for (stuck, left) in [(Some(devices[1]), vec![devices[1]]), (None, Vec::new())] {
        desk.stuck = stuck.map(Stuck::Packages);
        for _ in 0..60 {
            pass_a_minute(&mut desk).await?;
        }
        assert_eq!(with_packages(&mut desk)?, left);
    }
    desk.check(false)
}
