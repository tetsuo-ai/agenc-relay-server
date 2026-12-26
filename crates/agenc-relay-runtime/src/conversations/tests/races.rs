//! Requests that meet each other, and what happens while one of them is under way.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::service::{
    Answer, ClaimPackages, Close, Commit, Create, Download, Fetch, GetRosters, Item, Known, Leave,
    Operation, PutRoster, Send, Sync,
};
use agenc_relay_testkit::chats::{Heard, Phone};
use agenc_relay_types::AccountId;

use super::desk::{Desk, Stuck, TestResult};
use super::people::{direct, open_channel, policy};
use super::upkeep::{say, state, two_people};
use super::*;
use crate::conversations::READS_AT_ONCE;
use crate::conversations::jobs::ConversationJobOutput;
use crate::conversations::rows::DataKind;
use crate::test_support::FinishedWork;

/// Makes a request and stops when a worker has checked it. The service does not know the result
/// before the test releases it.
async fn check(desk: &mut Desk, phone: &Phone, request: impl Into<Request>) -> TestResult<u32> {
    let number = desk.post_as(phone, request)?;
    while desk.service.jobs.is_empty() {
        assert!(desk.step().await?, "nothing is checked");
    }
    desk.hold().await?;
    Ok(number)
}

/// Lets the service go on until storage has read so many things for it. The service does not hear
/// of them before the test releases them.
async fn wait_for_reads(desk: &mut Desk, count: usize) -> TestResult {
    while desk.service.reads.len() < count {
        assert!(desk.step().await?, "nothing is read");
    }
    for _ in 0..count {
        desk.hold().await?;
    }
    Ok(())
}

/// Lets everything end and returns the only answer.
async fn answer<O: Operation>(desk: &mut Desk, number: u32) -> TestResult<Answer<O::Output>> {
    desk.release()?;
    desk.settle().await?;
    let answers = desk.take_answers();
    let [(found, answer)] = &answers[..] else {
        return Err(format!("{} answers", answers.len()).into());
    };
    assert_eq!(*found, number);
    Ok(O::decode_answer(answer)?)
}

/// The accounts in a group, for somebody who would join now.
async fn accounts(
    desk: &mut Desk,
    phone: &mut Phone,
    id: ConversationId,
) -> TestResult<BTreeSet<AccountId>> {
    desk.prepare_join(phone, id).await?;
    let devices = phone.devices(id);
    phone.forget(id);
    let accounts = devices.iter().map(|device| device.principal.account);
    Ok(accounts.collect())
}

#[tokio::test]
async fn the_first_of_several_commits_wins() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    desk.add_to(&mut ann.phones[0], id, &mut bob).await?;
    desk.join(&mut ann.phones[1], id).await?;
    desk.catch_up(&mut ann.phones[0], id).await?;
    desk.catch_up(&mut bob.phones[0], id).await?;

    let now = desk.now();
    let mut numbers = Vec::new();
    for phone in ann.phones.iter_mut().chain(&mut bob.phones) {
        let commit = phone.commit(id, Edit::default(), now)?;
        numbers.push(desk.post_as(phone, commit)?);
    }
    // Only one of them is looked at. The others wait for it. All of them are in work.
    while desk.has_work()? {
        desk.work()?;
    }
    assert_eq!(desk.service.jobs.len() + desk.service.reads.len(), 1);
    assert_eq!(desk.service.lanes.len(), numbers.len());
    desk.settle().await?;
    assert_eq!(desk.service.lanes.len(), 0);
    let answers = desk.take_answers();
    let order: Vec<_> = answers.iter().map(|(number, _)| *number).collect();
    assert_eq!(order, numbers);
    let mut answers = answers
        .iter()
        .map(|(_, answer)| Commit::decode_answer(answer));
    let head = answers.next().ok_or("no answer")???.sequence;
    for answer in answers {
        assert_eq!(answer?, Err(Failure::Stale { epoch: 3, head }));
    }

    // Whoever was too late reads what has happened and tries again.
    let late = &mut bob.phones[0];
    late.discard(id);
    assert_eq!(desk.catch_up(late, id).await?, [Heard::Changed]);
    desk.commit_as(late, id, Edit::default()).await?;
    Ok(())
}

#[tokio::test]
async fn a_commit_does_not_get_into_a_later_conversation() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut eve = desk.add_member(2, 1).await?;
    let phone = &mut ann.phones[0];
    let channel = policy(open_channel("#talk", &[phone.device().principal]));
    let id = desk.create(phone, &channel).await?;
    // While Eve joins, Ann closes the channel and creates another one with the same ID.
    let join = desk.prepare_join(&mut eve.phones[0], id).await?;
    let number = check(&mut desk, &eve.phones[0], join).await?;
    desk.ask_as(phone, &Close { conversation: id }).await??;
    phone.forget(id);
    let create = phone.create_as(id, &channel, desk.now());
    desk.ask_as(phone, &create).await??;
    let stale = Failure::Stale { epoch: 0, head: 0 };
    assert_eq!(answer::<Commit>(&mut desk, number).await?, Err(stale));

    // She has to join the group that there is now.
    eve.phones[0].forget(id);
    desk.join(&mut eve.phones[0], id).await?;
    assert_eq!(desk.catch_up(phone, id).await?, [Heard::Changed]);
    desk.check(false)
}

#[tokio::test]
async fn a_later_conversation_has_a_group_of_its_own() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    let mut joe = desk.add_member(4, 1).await?;
    let phone = &mut ann.phones[0];
    let admin = phone.device().principal;
    let channel = open_channel("#talk", &[admin]);
    let (id, create) = phone.create(&policy(channel), desk.now());
    let close = Close { conversation: id };
    for member in [&mut bob, &mut eve] {
        desk.ask_as(phone, &create).await??;
        desk.join(&mut member.phones[0], id).await?;
        // The relay keeps the group in memory from now on.
        let group = accounts(&mut desk, &mut joe.phones[0], id).await?;
        let members = [admin.account, member.account(), joe.account()];
        assert_eq!(group, BTreeSet::from(members));
        desk.ask_as(phone, &close).await??;
    }
    Ok(())
}

#[tokio::test]
async fn damage_of_an_earlier_conversation_leaves_the_later_one_alone() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let phone = &mut ann.phones[0];
    let channel = policy(open_channel("#talk", &[phone.device().principal]));
    let (id, create) = phone.create(&channel, desk.now());
    desk.ask_as(phone, &create).await??;
    desk.lose(id, DataKind::Group, 0).await?;
    let download = Download {
        conversation: id,
        item: Item::Group,
        offset: 0,
    };
    let number = desk.post_as(&bob.phones[0], download)?;
    wait_for_reads(&mut desk, 1).await?;
    // Before the relay notices that it has lost the group, there is another one.
    desk.ask_as(phone, &Close { conversation: id }).await??;
    desk.ask_as(phone, &create).await??;
    let part = answer::<Download>(&mut desk, number).await??;
    assert_eq!(part.epoch, 0);
    assert!(!state(&mut desk, phone, id).await?.frozen);
    desk.check(false)
}

#[tokio::test]
async fn an_operator_hears_once_of_every_damaged_row() -> TestResult {
    let mut desk = Desk::new()?;
    let (mut ann, bob, id) = two_people(&mut desk).await?;
    for _ in 0..2 {
        say(&mut desk, &mut ann.phones[0], id).await?;
    }
    for sequence in [2, 3] {
        desk.lose(id, DataKind::Entry, sequence).await?;
        let fetch = Fetch {
            conversation: id,
            after: sequence - 1,
        };
        for phone in [&ann.phones[0], &bob.phones[0]] {
            desk.post_as(phone, fetch.clone())?;
        }
        wait_for_reads(&mut desk, 2).await?;
        desk.release()?;
        desk.settle().await?;
    }
    assert_eq!(desk.log_of("conversation_rows_damaged").await.len(), 2);
    Ok(())
}

#[tokio::test]
async fn what_is_deleted_before_it_is_read_is_not_damaged() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 2).await?;
    let eve = desk.add_member(3, READS_AT_ONCE).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &channel).await?;
    let edit = Edit {
        add: desk.claim(phone, id, &mut bob).await?,
        ..Edit::default()
    };
    desk.commit_as(phone, id, edit).await?;
    // Storage has so much to do that a Welcome has to wait.
    for phone in &eve.phones {
        let accounts = vec![Known {
            account: eve.account(),
            known: 0,
        }];
        desk.post_as(phone, GetRosters { accounts })?;
    }
    wait_for_reads(&mut desk, READS_AT_ONCE).await?;
    let download = Download {
        conversation: id,
        item: Item::Welcome,
        offset: 0,
    };
    let number = desk.post_as(&bob.phones[0], download)?;
    desk.settle().await?;
    assert_eq!(desk.service.for_storage.len(), 1);
    // Meanwhile Bob leaves, so that nobody needs it any more.
    let leave = Leave { conversation: id };
    desk.ask_as(&bob.phones[1], &leave).await??;
    desk.sweep().await?;
    desk.release()?;
    desk.settle().await?;
    let answers = desk.take_answers();
    assert_eq!(answers.len(), READS_AT_ONCE + 1);
    let mut answers = answers.iter();
    let answer = answers.find(|(found, _)| *found == number);
    let (_, answer) = answer.ok_or("no answer")?;
    assert_eq!(Download::decode_answer(answer)?, Err(Failure::NotFound));
    desk.check(false)
}

/// The number of the roster that the relay has.
fn roster_number(desk: &mut Desk, account: AccountId) -> TestResult<u64> {
    let account = desk.context()?.domain().account(account);
    Ok(account.ok_or("no account")?.roster_number())
}

#[tokio::test]
async fn what_storage_refuses_has_not_happened() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let eve = desk.add_member(3, 1).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut bob.phones[0], id).await?;
    desk.catch_up(&mut ann.phones[0], id).await?;
    let now = desk.now();
    let roster = ann.person.sign_roster(&ann.phones, now + 1);
    let other = policy(open_channel("#other", &[ann.principal()]));
    let account = ann.account();
    let phone = &mut ann.phones[0];
    let [first, second] = [desk.user_of(phone)?, desk.user_of(&bob.phones[0])?];
    let requests: [(UserId, Request); 8] = [
        (first, phone.create(&other, now).1.into()),
        (first, phone.say(id, "hello", now).into()),
        (first, phone.commit(id, Edit::default(), now)?.into()),
        (first, phone.packages(2, true, now).into()),
        (
            second,
            ClaimPackages {
                conversation: id,
                account: eve.account(),
            }
            .into(),
        ),
        (
            first,
            PutRoster {
                roster: roster.as_bytes().to_vec(),
                replaces: 0,
                approved: None,
            }
            .into(),
        ),
        (second, Leave { conversation: id }.into()),
        (first, Close { conversation: id }.into()),
    ];
    for (user, request) in requests {
        let known = desk.snapshot()?;
        let roster = roster_number(&mut desk, account)?;
        desk.take_notices();
        for (error, failure) in [
            (StorageError::LimitExceeded, Failure::Limit),
            (
                StorageError::QueueFull,
                Failure::Busy { retry_after: 1_000 },
            ),
        ] {
            let asked = desk.post(user, &request.encode()?)?;
            while !desk.is_storing()? {
                assert!(desk.step().await?, "{request:?} changes nothing");
            }
            desk.reject(error)?;
            desk.settle().await?;
            assert_eq!(desk.take_answers(), [(asked, failure.encode()?)]);
            assert!(desk.take_notices().is_empty());
            assert!(desk.snapshot()? == known, "{request:?}");
            assert_eq!(roster_number(&mut desk, account)?, roster);
            desk.check(false)?;
        }
        // Asking again works.
        desk.post(user, &request.encode()?)?;
        desk.settle().await?;
        let has_changed = desk.snapshot()? != known || roster_number(&mut desk, account)? != roster;
        assert!(has_changed, "{request:?}");
        desk.take_answers();
        desk.check(false)?;
    }
    Ok(())
}

/// Three phones, each with a channel of its own.
async fn three_writers(desk: &mut Desk) -> TestResult<Vec<(Phone, ConversationId)>> {
    let mut writers = Vec::new();
    for (seed, name) in [(1, "#one"), (2, "#two"), (3, "#three")] {
        let mut member = desk.add_member(seed, 1).await?;
        let channel = policy(open_channel(name, &[member.principal()]));
        let mut phone = member.phones.pop().ok_or("no phone")?;
        let id = desk.create(&mut phone, &channel).await?;
        writers.push((phone, id));
    }
    Ok(writers)
}

/// Has all of them send a message at the same time. The answers come in the same order.
fn write(desk: &mut Desk, writers: &mut [(Phone, ConversationId)]) -> TestResult<Vec<u32>> {
    let now = desk.now();
    let messages = writers.iter_mut().map(|(phone, id)| {
        let message = phone.say(*id, "hello", now);
        desk.post_as(phone, message)
    });
    messages.collect()
}

/// Lets everything end. Returns whose message is stored, and how many batches there were.
async fn stored(desk: &mut Desk, asked: &[u32]) -> TestResult<(Vec<bool>, usize)> {
    let mut batches = usize::from(desk.is_storing()?);
    while desk.step().await? {
        batches += usize::from(desk.is_storing()?);
    }
    let answers: BTreeMap<_, _> = desk.take_answers().into_iter().collect();
    let mut stored = Vec::new();
    for number in asked {
        let answer = Send::decode_answer(answers.get(number).ok_or("no answer")?)?;
        assert!(answer.is_ok() || answer == Err(BUSY), "{answer:?}");
        stored.push(answer.is_ok());
    }
    Ok((stored, batches))
}

/// The end of its log may be in a damaged page.
#[tokio::test]
async fn others_write_beside_a_conversation_that_storage_does_not_change() -> TestResult {
    let mut desk = Desk::new()?;
    let mut writers = three_writers(&mut desk).await?;
    let asked = write(&mut desk, &mut writers)?;
    assert_eq!(stored(&mut desk, &asked).await?, (vec![true; 3], 1));
    desk.stuck = Some(Stuck::End(writers[1].1));
    // Nobody knows yet which of them is the reason.
    let asked = write(&mut desk, &mut writers)?;
    assert_eq!(stored(&mut desk, &asked).await?, (vec![false; 3], 1));
    for _ in 0..3 {
        let asked = write(&mut desk, &mut writers)?;
        assert_eq!(stored(&mut desk, &asked).await?.0, [true, false, true]);
    }
    desk.stuck = None;
    // The message to the second one still has a batch of its own.
    for batches in [3, 1] {
        let asked = write(&mut desk, &mut writers)?;
        assert_eq!(stored(&mut desk, &asked).await?, (vec![true; 3], batches));
    }
    desk.check(false)
}

#[tokio::test]
async fn messages_that_are_too_much_together_are_stored_one_after_the_other() -> TestResult {
    let mut desk = Desk::new()?;
    let mut writers = three_writers(&mut desk).await?;
    let asked = write(&mut desk, &mut writers)?;
    desk.work()?;
    desk.reject(StorageError::LimitExceeded)?;
    assert_eq!(stored(&mut desk, &asked).await?, (vec![false; 3], 0));
    let asked = write(&mut desk, &mut writers)?;
    assert_eq!(stored(&mut desk, &asked).await?, (vec![true; 3], 3));

    // The relay forgets those that have ended.
    write(&mut desk, &mut writers[..1])?;
    desk.work()?;
    desk.reject(StorageError::QueueFull)?;
    let (phone, conversation) = (&writers[0].0, writers[0].1);
    desk.ask_as(phone, &Close { conversation }).await??;
    assert_eq!(desk.service.apart.len(), 1);
    desk.sweep().await?;
    assert!(desk.service.apart.is_empty());
    Ok(())
}

/// These requests are stored alone, and messages that came earlier go first.
#[tokio::test]
async fn who_leaves_or_closes_a_conversation_does_not_lose_the_messages_of_others() -> TestResult {
    let mut desk = Desk::new()?;
    let mut writers = three_writers(&mut desk).await?;
    let mut bob = desk.add_member(4, 1).await?;
    let (last, conversation) = writers.pop().ok_or("no writer")?;
    desk.join(&mut bob.phones[0], conversation).await?;
    let requests: [(&Phone, Request); 2] = [
        (&bob.phones[0], Leave { conversation }.into()),
        (&last, Close { conversation }.into()),
    ];
    for (phone, request) in requests {
        let mut asked = write(&mut desk, &mut writers[..1])?;
        asked.push(desk.post_as(phone, request)?);
        asked.extend(write(&mut desk, &mut writers[1..])?);
        desk.settle().await?;
        let answers = desk.take_answers();
        let numbers: Vec<_> = answers.iter().map(|(number, _)| *number).collect();
        assert_eq!(numbers, asked);
        let mut failures = answers.iter().map(|(_, answer)| Failure::decode(answer));
        assert!(failures.all(|failure| failure.is_err()));
    }
    desk.check(false)
}

#[tokio::test]
async fn who_loses_a_device_meanwhile_changes_nothing_with_it() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let mut bob = desk.add_member(2, 2).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut ann.phones[1], id).await?;
    desk.catch_up(&mut ann.phones[0], id).await?;

    // A device that commits is dropped.
    let last = &mut ann.phones[1];
    let commit = last.commit(id, Edit::default(), desk.now())?;
    check(&mut desk, last, commit).await?;
    let known = desk
        .context()?
        .conversations()
        .get(id)
        .ok_or("no channel")?;
    let head = known.open_log().ok_or("closed")?.head();
    let roster = ann.person.sign_roster(&ann.phones[..1], desk.now());
    desk.install(&roster).await?;
    desk.release()?;
    desk.settle().await?;
    let known = desk
        .context()?
        .conversations()
        .get(id)
        .ok_or("no channel")?;
    let log = known.open_log().ok_or("closed")?;
    // The others only learn that there is a device less.
    assert_eq!((log.epoch(), log.head()), (1, head + 1));
    let phone = &mut ann.phones[0];
    assert_eq!(
        desk.catch_up(phone, id).await?,
        [Heard::Directory(phone.device().principal.account)]
    );
    desk.take_answers();

    // A device that is added is dropped.
    let add = desk.claim(phone, id, &mut bob).await?;
    assert_eq!(add.len(), 2);
    let edit = Edit {
        add,
        ..Edit::default()
    };
    let commit = phone.commit(id, edit, desk.now())?;
    let number = check(&mut desk, phone, commit).await?;
    let roster = bob.person.sign_roster(&bob.phones[..1], desk.now());
    desk.install(&roster).await?;
    let answer = answer::<Commit>(&mut desk, number).await?;
    assert!(matches!(answer, Err(Failure::Stale { epoch: 1, .. })));
    Ok(())
}

#[tokio::test]
async fn a_dropped_device_neither_joins_nor_creates_anything() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 3).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    let own = policy(open_channel("#own", &[bob.principal()]));
    for joins in [true, false] {
        let mut last = bob.phones.pop().ok_or("no phone")?;
        let (other, create) = last.create(&own, desk.now());
        if joins {
            let join = desk.prepare_join(&mut last, id).await?;
            check(&mut desk, &last, join).await?;
        } else {
            check(&mut desk, &last, create).await?;
        }
        let roster = bob.person.sign_roster(&bob.phones, desk.now());
        desk.install(&roster).await?;
        desk.release()?;
        desk.settle().await?;
        let known = desk.context()?.conversations();
        let log = known.get(id).and_then(|one| one.open_log());
        assert_eq!(log.ok_or("no channel")?.head(), 0);
        assert!(known.get(other).is_none());
    }
    desk.check(false)
}

#[tokio::test]
async fn a_conversation_is_created_only_once() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let own = policy(open_channel("#own", &[bob.principal()]));
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let (id, create) = ann.phones[0].create(&channel, desk.now());
    // The answer may have been lost, so that the device asks again.
    for _ in 0..2 {
        let created = desk.ask_as(&ann.phones[0], &create).await??;
        assert_eq!(created.conversation, id);
    }
    // Nobody else gets the ID.
    let same = bob.phones[0].create_as(id, &own, desk.now());
    let answer = desk.ask_as(&bob.phones[0], &same).await?;
    assert_eq!(answer, Err(Failure::Conflict));
    desk.check(false)
}

#[tokio::test]
async fn a_check_that_fails_ends_only_its_request() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let channel = policy(open_channel("#talk", &[phone.device().principal]));
    let (_, create) = phone.create(&channel, desk.now());
    let number = desk.post_as(phone, create.clone())?;
    desk.work()?;
    desk.work()?;
    let FinishedWork::Crypto(mut message) = desk.fixture.next_finished_work().await? else {
        return Err("nothing is checked".into());
    };
    message.output = Ok(CryptoJobOutput::Conversation(ConversationJobOutput::Failed));
    desk.hand_over(FinishedWork::Crypto(message))?;
    let failure = Failure::invalid("the relay cannot check this");
    let answer = answer::<Create>(&mut desk, number).await?;
    assert_eq!(answer.map(|_| ()), Err(failure));
    assert!(desk.ask_as(phone, &create).await?.is_ok());
    let told = desk.log_of("conversation_check_failed").await;
    assert_eq!(told.len(), 1);
    Ok(())
}

#[tokio::test]
async fn a_device_that_comes_back_finds_what_it_has_done() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    assert_eq!(desk.ask_as(phone, &Sync {}).await??.one_time, 1);
    let packages = phone.packages(3, false, desk.now());
    check(&mut desk, phone, packages).await?;
    // Its connection is lost. It asks in the next one while the relay still checks the packages.
    desk.log_in(&phone.device(), "again").await?;
    let number = desk.post_as(phone, Sync {})?;
    while desk.has_work()? {
        desk.work()?;
    }
    assert!(desk.take_answers().is_empty());
    desk.release()?;
    desk.settle().await?;
    let answers = desk.take_answers();
    let (_, last) = answers.last().filter(|one| one.0 == number).ok_or("no")?;
    assert_eq!(Sync::decode_answer(last)??.one_time, 4);
    Ok(())
}

#[tokio::test]
async fn the_second_of_two_rosters_has_to_know_the_first() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 2).await?;
    let now = desk.now();
    let replaces = desk.ask_as(&ann.phones[0], &Sync {}).await??.roster_number;
    let mut numbers = Vec::new();
    for number in 0..2 {
        let new = Phone::new(&ann.person, now);
        let devices = ann.phones.iter().chain([&new]);
        let roster = ann
            .person
            .sign_roster_with(replaces + 1 + number, devices, now);
        let put = PutRoster {
            roster: roster.as_bytes().to_vec(),
            replaces,
            approved: None,
        };
        let phone = &ann.phones[usize::try_from(number)?];
        numbers.push(desk.post_as(phone, put)?);
    }
    desk.settle().await?;
    let answers = desk.take_answers();
    let [(first, installed), (second, refused)] = &answers[..] else {
        return Err("not two answers".into());
    };
    assert_eq!([*first, *second], numbers[..]);
    assert_eq!(PutRoster::decode_answer(installed)?, Ok(()));
    assert_eq!(PutRoster::decode_answer(refused)?, Err(Failure::Conflict));
    let known = desk.ask_as(&ann.phones[0], &Sync {}).await??.roster_number;
    assert_eq!(known, replaces + 1);
    Ok(())
}

#[tokio::test]
async fn the_number_of_a_roster_may_be_a_minute_ahead_of_the_relay() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let now = desk.now();
    let latest = now + 60_000;
    let known = roster_number(&mut desk, ann.account())?;
    for (number, is_good) in [(latest + 1, false), (latest, true)] {
        let roster = ann.person.sign_roster_with(number, &ann.phones, now);
        let put = PutRoster {
            roster: roster.as_bytes().to_vec(),
            replaces: 0,
            approved: None,
        };
        let answer = desk.ask_as(&ann.phones[0], &put).await?;
        assert_eq!(answer.is_ok(), is_good, "{answer:?}");
        let now_known = roster_number(&mut desk, ann.account())?;
        assert_eq!(now_known, if is_good { number } else { known });
    }
    Ok(())
}

#[tokio::test]
async fn two_devices_may_deliver_the_same_roster_at_once() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let roster = ann.person.sign_roster(&ann.phones, desk.now() + 1);
    let put = PutRoster {
        roster: roster.as_bytes().to_vec(),
        replaces: 0,
        approved: None,
    };
    // While the relay reads the old one for the first device, it installs the second one's.
    let number = desk.post_as(&ann.phones[0], put.clone())?;
    wait_for_reads(&mut desk, 1).await?;
    desk.ask_as(&ann.phones[1], &put).await??;
    assert_eq!(answer::<PutRoster>(&mut desk, number).await?, Ok(()));
    assert_eq!(roster_number(&mut desk, ann.account())?, roster.number());
    Ok(())
}

#[tokio::test]
async fn nobody_gets_the_same_one_time_package_as_somebody_else() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut bob.phones[0], id).await?;
    // She has two of them and a last resort.
    let packages = eve.phones[0].packages(1, true, desk.now());
    desk.ask_as(&eve.phones[0], &packages).await??;
    let mut found = BTreeSet::new();
    for _ in 0..2 {
        for member in [&ann, &bob] {
            let claim = ClaimPackages {
                conversation: id,
                account: eve.account(),
            };
            desk.post_as(&member.phones[0], claim)?;
        }
        desk.settle().await?;
        for (_, answer) in desk.take_answers() {
            let claimed = ClaimPackages::decode_answer(&answer)??;
            assert_eq!(claimed.packages.len(), 1);
            found.insert(claimed.packages[0].package.0.clone());
        }
    }
    assert_eq!(found.len(), 3);
    assert!(found.contains(&packages.last_resort));
    desk.check(false)
}

#[tokio::test]
async fn what_is_checked_while_the_clock_is_lost_is_not_stored() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let phone = &mut ann.phones[0];
    let (_, create) = phone.create(&channel, desk.now());
    let known = desk.snapshot()?;
    let number = check(&mut desk, phone, create.clone()).await?;
    desk.context()?.set_untrusted_wall_for_test(None);
    let created = answer::<Create>(&mut desk, number).await?;
    assert_eq!(created, Err(Failure::Unavailable));
    assert!(desk.snapshot()? == known);

    desk.wait(1)?;
    desk.ask_as(phone, &create).await??;
    Ok(())
}

#[tokio::test]
async fn what_is_deleted_meanwhile_is_not_handed_out() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 2).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    let phone = &mut ann.phones[0];
    for _ in 0..3 {
        let message = phone.say(id, "hello", desk.now());
        desk.ask_as(phone, &message).await??;
    }

    // Entries that everybody has read are deleted while the device asks for them once more.
    let fetch = Fetch {
        conversation: id,
        after: 0,
    };
    let number = desk.post_as(phone, fetch)?;
    while !desk.is_waiting() {
        assert!(desk.step().await?);
    }
    desk.hold().await?;
    let known = desk.context()?.conversations_mut();
    known.acknowledge(id, &phone.device(), 2);
    desk.sweep().await?;
    let trimmed = Failure::Trimmed { first: 3 };
    assert_eq!(answer::<Fetch>(&mut desk, number).await?, Err(trimmed));

    // A device that was dropped has no key packages any more.
    let claim = ClaimPackages {
        conversation: id,
        account: bob.account(),
    };
    let number = desk.post_as(phone, claim)?;
    while !desk.is_waiting() {
        assert!(desk.step().await?);
    }
    desk.hold().await?;
    let roster = bob.person.sign_roster(&bob.phones[1..], desk.now());
    desk.install(&roster).await?;
    let claimed = answer::<ClaimPackages>(&mut desk, number).await??;
    let devices: Vec<_> = claimed.packages.iter().map(|one| one.device).collect();
    assert_eq!(devices, [bob.phones[1].device().id()]);
    desk.check(false)
}
