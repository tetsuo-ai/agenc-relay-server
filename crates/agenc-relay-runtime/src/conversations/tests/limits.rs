//! How much a client may ask for, and how much the relay keeps.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use agenc_relay_config::RateKey;
use agenc_relay_conversations::EncodingError;
use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::ConversationId;
use agenc_relay_conversations::limits::{
    ACCOUNT_UNITS, GUEST_UNITS, MAX_ACCOUNT_CONVERSATIONS, MAX_CONVERSATION_DEVICES, MAX_LISTED,
    MAX_MESSAGE_BYTES, MAX_ONE_TIME_PACKAGES, MEMBER_COMMITS, ONE_TIME_CLAIMS_PER_HOUR,
};
use agenc_relay_conversations::link::LinkSecret;
use agenc_relay_conversations::policy::{JoinRule, Role};
use agenc_relay_conversations::service::{
    Answer, ClaimPackages, DescribeAccounts, Event, Fetch, GetRosters, Item, Known, Leave, LinkGet,
    ListChannels, LogEntry, Operation as _, PutRoster, Sync,
};
use agenc_relay_conversations::stored::{
    Member as Reader, StoredConversation, StoredLog, StoredMembers,
};
use agenc_relay_domain::{
    AccountCommand, CanonicalCommand, ChannelTarget, DirectMessagePolicy, PlanDecision,
};
use agenc_relay_storage::{BulkWrite, StorageAccountingLimits, StorageMutationBatch, TableId};
use agenc_relay_testkit::chats::{Person, Phone};
use agenc_relay_testkit::{DomainTestIdentity, account_id};
use agenc_relay_types::{AccountId, ChannelName};

use super::desk::{Desk, TestResult};
use super::people::{Member, direct, name_as, open_channel, policy};
use super::*;
use crate::admission::BucketKey;
use crate::conversations::budgets::Budget;
use crate::conversations::rows::{DataKind, StateKey, data_key};
use crate::conversations::state::KeepLimits;
use crate::test_support::{FIXTURE_NETWORK, TEST_CONVERSATION_LIMITS, plan_live};

fn busy(retry_after: u32) -> Failure {
    Failure::Busy { retry_after }
}

/// How many units an account has left. `None`: its budget is overdrawn.
fn units_left(desk: &mut Desk, account: AccountId) -> TestResult<Option<usize>> {
    let now = desk.context()?.now();
    let budgets = &desk.service.budgets;
    let has = |units| budgets.check(now, Budget::Account(account), units).is_ok();
    Ok((0..=ACCOUNT_UNITS).rev().find(|units| has(*units)))
}

#[tokio::test]
async fn a_request_costs_units() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let bob = desk.add_member(2, 1).await?;
    let account = ann.account();
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    desk.write_entries(id, 10, 10_000).await?;
    let now = desk.now();
    let roster = ann.person.sign_roster(&ann.phones, now + 1);
    let (_, mut refused) = ann.phones[0].create(&talk, now);
    refused.ratchet_tree.truncate(100);
    let rosters = vec![Known { account, known: 0 }; 10];
    let requests: [(Request, usize); 8] = [
        (Sync {}.into(), 1),
        (ann.phones[0].packages(1, true, now).into(), 1),
        (refused.into(), 20),
        (
            PutRoster {
                roster: roster.as_bytes().to_vec(),
                replaces: 0,
                approved: None,
            }
            .into(),
            20,
        ),
        (
            ClaimPackages {
                conversation: id,
                account: bob.account(),
            }
            .into(),
            10,
        ),
        // Every started 32 KiB of the answer cost a unit. This one has a little more than 100,000
        // bytes, and the next one more than 50,000.
        (
            Fetch {
                conversation: id,
                after: 0,
            }
            .into(),
            4,
        ),
        (GetRosters { accounts: rosters }.into(), 2),
        (Leave { conversation: id }.into(), 1),
    ];
    let user = desk.user_of(&ann.phones[0])?;
    for (request, price) in requests {
        desk.wait(100)?;
        assert_eq!(units_left(&mut desk, account)?, Some(ACCOUNT_UNITS));
        desk.ask_bytes(user, &request.encode()?).await?;
        let left = units_left(&mut desk, account)?;
        assert_eq!(left, Some(ACCOUNT_UNITS - price), "{request:?}");
    }

    // One that the relay does not understand costs something too.
    let answer = desk.ask_bytes(user, b"what").await?;
    assert_eq!(answer, Failure::from(EncodingError::Malformed).encode()?);
    assert_eq!(units_left(&mut desk, account)?, Some(ACCOUNT_UNITS - 2));
    assert_eq!(units_left(&mut desk, bob.account())?, Some(ACCOUNT_UNITS));

    // An edit costs as much as a conversation.
    desk.wait(100)?;
    let commit = ann.phones[0].commit(id, Edit::default(), now)?;
    desk.ask_as(&ann.phones[0], &commit).await??;
    assert_eq!(units_left(&mut desk, account)?, Some(ACCOUNT_UNITS - 20));
    Ok(())
}

#[tokio::test]
async fn a_request_that_has_to_wait_is_paid_once() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut ann.phones[1], id).await?;
    desk.catch_up(&mut ann.phones[0], id).await?;
    desk.wait(100)?;
    // The relay checks one commit after the other.
    for phone in &mut ann.phones {
        let commit = phone.commit(id, Edit::default(), desk.now())?;
        desk.post_as(phone, commit)?;
    }
    desk.settle().await?;
    assert_eq!(desk.take_answers().len(), 2);
    let left = units_left(&mut desk, ann.account())?;
    assert_eq!(left, Some(ACCOUNT_UNITS - 2 * 20));
    Ok(())
}

#[tokio::test]
async fn who_has_no_units_left_has_to_wait() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let bob = desk.add_member(2, 1).await?;
    desk.wait(100)?;
    let account = ann.account();
    for number in 0..ACCOUNT_UNITS {
        // The devices of an account share its budget.
        let phone = &ann.phones[number % 2];
        assert!(desk.ask_as(phone, &Sync {}).await?.is_ok());
    }
    assert_eq!(desk.ask_as(&ann.phones[0], &Sync {}).await?, Err(busy(50)));
    assert_eq!(desk.ask_as(&ann.phones[1], &Sync {}).await?, Err(busy(50)));
    assert!(desk.ask_as(&bob.phones[0], &Sync {}).await?.is_ok());

    // There have to be enough units for the least that a request costs. Nothing is done and nothing
    // is taken before.
    let talk = direct(&ann, &bob);
    let (_, create) = ann.phones[0].create(&talk, desk.now());
    let answer = desk.ask_as(&ann.phones[0], &create).await?;
    assert_eq!(answer, Err(busy(1_000)));
    assert_eq!(units_left(&mut desk, account)?, Some(0));
    desk.wait(1)?;
    assert!(desk.ask_as(&ann.phones[0], &create).await?.is_ok());
    assert_eq!(units_left(&mut desk, account)?, Some(0));
    Ok(())
}

#[tokio::test]
async fn a_long_answer_can_overdraw_the_budget() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &talk).await?;
    desk.write_entries(id, 10, 10_000).await?;
    desk.wait(100)?;
    let budget = Budget::Account(phone.device().principal.account);
    let now = desk.context()?.now();
    let budgets = &mut desk.service.budgets;
    budgets.charge(now, budget, ACCOUNT_UNITS - 1);
    let fetch = Fetch {
        conversation: id,
        after: 0,
    };
    assert_eq!(desk.ask_as(phone, &fetch).await??.entries.len(), 10);
    // Three units are missing, and the next request needs one.
    assert_eq!(desk.ask_as(phone, &Sync {}).await?, Err(busy(200)));
    Ok(())
}

#[tokio::test]
async fn a_session_without_an_account_has_a_small_budget_of_its_own() -> TestResult {
    let mut desk = Desk::new()?;
    let [one, other] = [
        desk.log_in_without(None, "one").await?,
        desk.log_in_without(None, "other").await?,
    ];
    let ann = Person::new(FIXTURE_NETWORK, account_id(1), 1);
    let (_, open) = Phone::new(&ann, desk.now()).open_link(&LinkSecret::generate()?);
    let get = LinkGet { link: open.link };
    assert_eq!(desk.ask(one, &open).await?, Ok(()));
    for _ in 1..GUEST_UNITS {
        assert!(desk.ask(one, &get).await?.is_ok());
    }
    assert_eq!(desk.ask(one, &get).await?, Err(busy(1_000)));
    assert!(desk.ask(other, &get).await?.is_ok());
    desk.wait(1)?;
    assert!(desk.ask(one, &get).await?.is_ok());
    Ok(())
}

#[tokio::test]
async fn messages_count_towards_the_limits_of_the_plain_chat() -> TestResult {
    let mut desk = Desk::new()?;
    let mut people = Vec::new();
    for seed in 1..=5 {
        people.push(desk.add_member(seed, 1).await?);
    }
    let admin = people[0].principal();
    let id = desk
        .create(
            &mut people[0].phones[0],
            &policy(open_channel("#talk", &[admin])),
        )
        .await?;
    for person in &mut people[1..] {
        desk.join(&mut person.phones[0], id).await?;
    }
    for person in &mut people {
        desk.catch_up(&mut person.phones[0], id).await?;
    }
    desk.wait(100)?;

    // An account may send ten messages at once.
    for person in &mut people[..4] {
        for _ in 0..10 {
            assert!(say(&mut desk, &mut person.phones[0], id).await?.is_ok());
        }
    }
    // These forty are all that a channel takes at once. Asking for more costs the account nothing.
    // A channel takes ten in a second, so the next one has room after a tenth of it.
    let answer = say(&mut desk, &mut people[4].phones[0], id).await?;
    assert_eq!(answer, Err(busy(100)));
    let account = BucketKey::Account(people[4].account());
    assert_eq!(left(&mut desk, RateKey::AccountMessage, account)?, 10);

    // Every second there is room for two more of an account and ten more of a channel.
    desk.wait(1)?;
    let phone = &mut people[0].phones[0];
    for _ in 0..2 {
        assert!(say(&mut desk, phone, id).await?.is_ok());
    }
    assert_eq!(say(&mut desk, phone, id).await?, Err(busy(500)));
    let channel = BucketKey::Conversation(id);
    assert_eq!(left(&mut desk, RateKey::ChannelMessage, channel)?, 8);

    // Those of a direct conversation count only for the account.
    let talk = direct(&people[0], &people[1]);
    let phone = &mut people[0].phones[0];
    let id = desk.create(phone, &talk).await?;
    desk.wait(100)?;
    assert!(say(&mut desk, phone, id).await?.is_ok());
    let account = BucketKey::Account(people[0].account());
    assert_eq!(left(&mut desk, RateKey::AccountMessage, account)?, 9);
    let channel = BucketKey::Conversation(id);
    assert_eq!(left(&mut desk, RateKey::ChannelMessage, channel)?, 40);
    Ok(())
}

/// How many messages the plain chat still takes.
fn left(desk: &mut Desk, kind: RateKey, key: BucketKey) -> TestResult<u64> {
    let context = desk.context()?;
    let now = context.now();
    Ok(context.buckets_mut().available(now, kind, key))
}

async fn say(desk: &mut Desk, phone: &mut Phone, id: ConversationId) -> TestResult<Answer<u64>> {
    let message = phone.say(id, "hello", desk.now());
    let answer = desk.ask_as(phone, &message).await?;
    Ok(answer.map(|accepted| accepted.sequence))
}

/// A message writes its entry and the log of its conversation. The log is longest when every
/// device of a channel still needs a Welcome of its own.
#[test]
fn a_full_batch_of_messages_fits_into_one_commit() -> TestResult {
    let mut log = StoredLog::new(0, 1);
    for commit in 1..=u64::try_from(MAX_CONVERSATION_DEVICES)? {
        log.append(commit, Event::Commit(vec![1]), 256)?;
        log.advance(commit, 1, 1);
    }
    let log = log.encode()?;

    let mut rows = Vec::new();
    // The last message may be the one that is too much.
    let mut left = MESSAGE_BYTES_PER_BATCH - 1 + MAX_MESSAGE_BYTES;
    for number in 0..MESSAGES_PER_BATCH {
        let message = vec![1; left.div_ceil(MESSAGES_PER_BATCH - number)];
        left -= message.len();
        let entry = LogEntry {
            sequence: 1,
            accepted_at: 1,
            event: Event::Message(message),
        };
        let mut id = [0; 32];
        id[..8].copy_from_slice(&number.to_be_bytes());
        let id = ConversationId::from_bytes(id);
        let key = data_key(id, DataKind::Entry, entry.sequence)?;
        rows.push(BulkWrite::put(
            TableId::ConversationData,
            key,
            entry.encode()?,
        )?);
        let key = StateKey::Log(id).stored()?;
        rows.push(BulkWrite::put(StateKey::TABLE, key, log.clone())?);
    }
    let empty = StorageAccountingLimits {
        current_logical_database_bytes: 0,
        current_bulk_database_bytes: 0,
        current_backup_stream_bytes: 0,
        database_max_bytes: u64::MAX,
        backup_max_bytes: u64::MAX,
    };
    StorageMutationBatch::preflight_contents(empty, &mut [], &rows)?;
    Ok(())
}

#[tokio::test]
async fn members_of_a_channel_change_its_group_only_now_and_then() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    desk.join(&mut bob.phones[0], id).await?;
    desk.catch_up(&mut ann.phones[0], id).await?;
    let phone = &mut bob.phones[0];
    // Joining was the first one.
    for _ in 1..10 {
        desk.commit_as(phone, id, Edit::default()).await?;
    }
    let commit = phone.commit(id, Edit::default(), desk.now())?;
    assert_eq!(desk.ask_as(phone, &commit).await?, Err(busy(30_000)));
    phone.discard(id);

    // An admin does it as often as necessary.
    desk.wait(29)?;
    desk.catch_up(&mut ann.phones[0], id).await?;
    for _ in 0..12 {
        desk.commit_as(&mut ann.phones[0], id, Edit::default())
            .await?;
    }
    // What the relay refuses does not count.
    let stale = desk.ask_as(phone, &commit).await?;
    assert!(matches!(stale, Err(Failure::Stale { .. })));
    desk.catch_up(phone, id).await?;
    desk.wait(1)?;
    desk.commit_as(phone, id, Edit::default()).await?;
    let commit = phone.commit(id, Edit::default(), desk.now())?;
    assert_eq!(desk.ask_as(phone, &commit).await?, Err(busy(30_000)));
    Ok(())
}

#[tokio::test]
async fn the_two_of_a_direct_conversation_change_their_group_as_they_like() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    desk.add_to(&mut ann.phones[0], id, &mut bob).await?;
    for _ in 0..12 {
        desk.commit_as(&mut bob.phones[0], id, Edit::default())
            .await?;
    }
    Ok(())
}

#[tokio::test]
async fn a_device_leaves_only_so_many_key_packages() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    // The first one is there since the device was added.
    let packages = phone.packages(MAX_ONE_TIME_PACKAGES - 1, false, desk.now());
    assert_eq!(desk.ask_as(phone, &packages).await?, Ok(()));
    let another = phone.packages(1, false, desk.now());
    let answer = desk.ask_as(phone, &another).await?;
    assert_eq!(answer, Err(Failure::Limit));
    // The same ones again are no more than before.
    assert_eq!(desk.ask_as(phone, &packages).await?, Ok(()));
    let known = desk.ask_as(phone, &Sync {}).await??;
    assert_eq!(usize::from(known.one_time), MAX_ONE_TIME_PACKAGES);
    desk.check(false)
}

#[tokio::test]
async fn one_time_key_packages_are_handed_out_only_so_often() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    let packages = bob.phones[0].packages(3, true, desk.now());
    desk.ask_as(&bob.phones[0], &packages).await??;
    let claim = ClaimPackages {
        conversation: id,
        account: bob.account(),
    };
    let is_last_resort = async |desk: &mut Desk| {
        let claimed = desk.ask_as(&ann.phones[0], &claim).await??;
        TestResult::Ok(claimed.packages[0].package.0 == packages.last_resort)
    };
    assert!(!is_last_resort(&mut desk).await?);
    let now = desk.context()?.now();
    let budget = Budget::Claims(bob.account());
    let budgets = &mut desk.service.budgets;
    assert!(
        budgets
            .check(now, budget, ONE_TIME_CLAIMS_PER_HOUR)
            .is_err()
    );
    budgets.charge(now, budget, ONE_TIME_CLAIMS_PER_HOUR - 1);
    // Now everybody gets the same one, for which nothing is charged.
    for _ in 0..2 {
        assert!(is_last_resort(&mut desk).await?);
    }
    desk.wait(112)?;
    assert!(is_last_resort(&mut desk).await?);
    desk.wait(1)?;
    assert!(!is_last_resort(&mut desk).await?);
    assert!(is_last_resort(&mut desk).await?);
    Ok(())
}

/// Each channel lacks another phone of Bob, so that the claims are for different packages.
#[tokio::test]
async fn claims_at_the_same_time_get_no_more_than_one_after_the_other() -> TestResult {
    let mut desk = Desk::new()?;
    let mut bob = desk.add_member(2, 2).await?;
    let account = bob.account();
    let mut last_resorts = Vec::new();
    let mut claims = Vec::new();
    for (seed, phone) in (3..).zip(&mut bob.phones) {
        let packages = phone.packages(1, true, desk.now());
        desk.ask_as(phone, &packages).await??;
        last_resorts.push(packages.last_resort);
        let mut admin = desk.add_member(seed, 1).await?;
        let name = format!("#talk-{seed}");
        let channel = policy(open_channel(&name, &[admin.principal()]));
        let conversation = desk.create(&mut admin.phones[0], &channel).await?;
        desk.join(phone, conversation).await?;
        let claim = ClaimPackages {
            conversation,
            account,
        };
        claims.push((admin, claim));
    }
    let now = desk.context()?.now();
    let budget = Budget::Claims(account);
    let budgets = &mut desk.service.budgets;
    budgets.charge(now, budget, ONE_TIME_CLAIMS_PER_HOUR - 1);

    for (admin, claim) in claims {
        desk.post_as(&admin.phones[0], claim)?;
    }
    desk.settle().await?;
    let answers = desk.take_answers();
    let is_last_resort = answers.iter().map(|(_, answer)| {
        let claimed = ClaimPackages::decode_answer(answer)??;
        TestResult::Ok(last_resorts.contains(&claimed.packages[0].package.0))
    });
    let is_last_resort: Vec<_> = is_last_resort.collect::<Result<_, _>>()?;
    assert_eq!(is_last_resort, [false, true]);
    Ok(())
}

#[tokio::test]
async fn only_what_is_stored_counts() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let eve = desk.add_member(3, 1).await?;
    let channel = policy(open_channel("#talk", &[ann.principal()]));
    let id = desk.create(&mut ann.phones[0], &channel).await?;
    let phone = &mut bob.phones[0];
    desk.join(phone, id).await?;
    desk.wait(100)?;
    let user = desk.user_of(phone)?;
    let commit: Request = phone.commit(id, Edit::default(), desk.now())?.into();
    let commits = Budget::Commits(phone.device().principal.account, id);
    let claim: Request = ClaimPackages {
        conversation: id,
        account: eve.account(),
    }
    .into();
    let claims = Budget::Claims(eve.account());
    for (request, budget, most) in [
        (commit, commits, MEMBER_COMMITS),
        (claim, claims, ONE_TIME_CLAIMS_PER_HOUR),
    ] {
        for is_stored in [false, true] {
            desk.post(user, &request.encode()?)?;
            while !desk.is_storing()? {
                assert!(desk.step().await?, "{budget:?}");
            }
            if is_stored {
                desk.commit().await?;
            } else {
                desk.reject(StorageError::QueueFull)?;
            }
            let now = desk.context()?.now();
            let is_full = desk.service.budgets.check(now, budget, most).is_ok();
            assert_eq!(is_full, !is_stored, "{budget:?}");
        }
    }
    Ok(())
}

/// Puts an account into so many channels of somebody else, who alone lets people in.
async fn fill(desk: &mut Desk, admin: &Member, member: &Member, count: usize) -> TestResult {
    let device = admin.phones[0].device();
    let admin = admin.principal();
    let member = member.principal();
    let context = desk.context()?;
    let mut update = Update::default();
    for number in 0..count {
        let mut channel = open_channel(&format!("#room-{number}"), &[admin]);
        channel.join = JoinRule::Invited;
        name_as(&mut channel, member, Role::Member);
        let record = StoredConversation::new(policy(channel), admin.account, None);
        let mut members = StoredMembers::default();
        members.devices.insert(device, Reader::new(0));
        let log = StoredLog::new(0, 100);
        update.create(room(number), record, members, log);
    }
    let change = Change {
        update,
        ..Change::default()
    };
    stage(context, change).map_err(|refused| format!("refused: {refused:?}"))?;
    desk.commit().await
}

/// The ID of a conversation that no device has created.
pub(super) fn room(number: usize) -> ConversationId {
    let mut id = [1; 32];
    id[..8].copy_from_slice(&number.to_be_bytes());
    ConversationId::from_bytes(id)
}

#[tokio::test]
async fn an_account_takes_part_in_so_many_conversations_at_once() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    fill(&mut desk, &ann, &bob, MAX_ACCOUNT_CONVERSATIONS - 1).await?;
    desk.wait(100)?;

    let phone = &mut eve.phones[0];
    let admin = [phone.device().principal];
    let last = desk
        .create(phone, &policy(open_channel("#last", &admin)))
        .await?;
    desk.join(&mut bob.phones[0], last).await?;
    // Another device needs no room of its own.
    desk.add_phone(&mut bob).await?;
    desk.join(&mut bob.phones[1], last).await?;

    // Now there is no room for another one: neither by the hand of somebody else nor by its own.
    let mut channel = open_channel("#one-more", &admin);
    name_as(&mut channel, bob.principal(), Role::Member);
    let (_, create) = phone.create(&policy(channel), desk.now());
    assert_eq!(desk.ask_as(phone, &create).await?, Err(Failure::Limit));
    let own = policy(open_channel("#own", &[bob.principal()]));
    let (_, own) = bob.phones[0].create(&own, desk.now());
    let answer = desk.ask_as(&bob.phones[0], &own).await?;
    assert_eq!(answer, Err(Failure::Limit));
    let open = policy(open_channel("#open", &admin));
    let open = desk.create(phone, &open).await?;
    let join = desk.prepare_join(&mut bob.phones[0], open).await?;
    let answer = desk.ask_as(&bob.phones[0], &join).await?;
    assert_eq!(answer, Err(Failure::Limit));

    // One that the account has left does not count, although it may still be named there.
    let leave = Leave {
        conversation: room(7),
    };
    desk.ask_as(&bob.phones[0], &leave).await??;
    assert!(desk.ask_as(phone, &create).await?.is_ok());
    assert_eq!(
        desk.ask_as(&bob.phones[0], &own).await?,
        Err(Failure::Limit)
    );
    Ok(())
}

/// The relay looks through the conversations of an account to see whether somebody may know it. It
/// does so for an account and not each time that a request names it.
#[tokio::test]
async fn a_request_that_names_an_account_a_hundred_times_makes_little_more_work() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let eve = desk.add_member(3, 1).await?;
    fill(&mut desk, &ann, &bob, 500).await?;
    let user = desk.user_of(&bob.phones[0])?;
    desk.set(user, || {
        AccountCommand::DirectMessages(DirectMessagePolicy::Deny)
    })
    .await?;
    desk.settle().await?;
    let account = bob.account();
    let known = Known { account, known: 1 };
    let requests: [fn(Known, usize) -> Request; 2] = [
        |one, count| {
            let accounts = vec![one.account; count];
            DescribeAccounts { accounts }.into()
        },
        |one, count| {
            let accounts = vec![one; count];
            GetRosters { accounts }.into()
        },
    ];
    for request in requests {
        let mut least = [Duration::MAX; 2];
        for _ in 0..5 {
            for (least, count) in least.iter_mut().zip([1, MAX_LISTED]) {
                desk.post_as(&eve.phones[0], request(known.clone(), count))?;
                let start = Instant::now();
                desk.work()?;
                *least = start.elapsed().min(*least);
                assert_eq!(desk.take_answers().len(), 1);
            }
        }
        let [once, often] = least;
        assert!(often < once * 20, "{once:?}, {often:?}");
    }
    Ok(())
}

#[tokio::test]
async fn channels_are_listed_in_parts() -> TestResult {
    let mut desk = Desk::new()?;
    let ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    fill(&mut desk, &ann, &bob, MAX_LISTED + 1).await?;
    let mut after = String::new();
    for (count, more) in [(MAX_LISTED, true), (1, false), (0, false)] {
        let list = ListChannels {
            after: after.clone(),
        };
        let listed = desk.ask_as(&ann.phones[0], &list).await??;
        assert_eq!((listed.channels.len(), listed.more), (count, more));
        for channel in listed.channels {
            assert!(after < channel.name);
            assert_eq!(channel.accounts, 1);
            after = channel.name;
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_full_relay_takes_nothing_more_but_messages() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let id = desk.create(&mut ann.phones[0], &talk).await?;
    let bytes = desk.context()?.conversations().bytes();
    desk.set_limits(KeepLimits {
        total: bytes + 1_000,
        ..TEST_CONVERSATION_LIMITS
    })?;
    let phone = &mut ann.phones[0];
    let own = policy(open_channel("#own", &[phone.device().principal]));
    let (other, create) = phone.create(&own, desk.now());
    assert_eq!(desk.ask_as(phone, &create).await?, Err(Failure::Limit));
    phone.forget(other);
    let commit = phone.commit(id, Edit::default(), desk.now())?;
    assert_eq!(desk.ask_as(phone, &commit).await?, Err(Failure::Limit));
    phone.discard(id);
    let packages = bob.phones[0].packages(1, false, desk.now());
    let answer = desk.ask_as(&bob.phones[0], &packages).await?;
    assert_eq!(answer, Err(Failure::Limit));

    // For a message the oldest ones make room.
    assert_eq!(say(&mut desk, phone, id).await?, Ok(1));
    assert_eq!(say(&mut desk, phone, id).await?, Ok(2));
    Ok(())
}

#[tokio::test]
async fn without_memory_for_more_people_the_others_go_on() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 2).await?;
    let mut bob = desk.add_member(2, 1).await?;
    let mut eve = desk.add_member(3, 1).await?;
    let admin = [ann.principal()];
    let (first, second) = ann.phones.split_at_mut(1);
    let (phone, second) = (&mut first[0], &mut second[0]);
    let room = policy(open_channel("#room", &admin));
    let room = desk.create(phone, &room).await?;
    desk.join(&mut bob.phones[0], room).await?;
    desk.catch_up(phone, room).await?;

    let limited = |memory| KeepLimits {
        memory,
        ..TEST_CONVERSATION_LIMITS
    };
    let memory = desk.context()?.conversations().memory();
    desk.set_limits(limited(memory))?;
    let (other, create) = phone.create(&policy(open_channel("#other", &admin)), desk.now());
    assert_eq!(desk.ask_as(phone, &create).await?, Err(Failure::Limit));
    phone.forget(other);
    for newcomer in [&mut *second, &mut eve.phones[0]] {
        let join = desk.prepare_join(newcomer, room).await?;
        assert_eq!(desk.ask_as(newcomer, &join).await?, Err(Failure::Limit));
        newcomer.forget(room);
    }

    // Nothing of this takes more memory. When somebody goes, somebody else can come.
    assert!(say(&mut desk, phone, room).await?.is_ok());
    desk.commit_as(phone, room, Edit::default()).await?;
    let leave = Leave { conversation: room };
    desk.ask_as(&bob.phones[0], &leave).await??;
    desk.catch_up(phone, room).await?;
    let go = Edit {
        remove: vec![bob.phones[0].device()],
        ..Edit::default()
    };
    desk.commit_as(phone, room, go).await?;
    desk.join(&mut eve.phones[0], room).await?;
    desk.catch_up(phone, room).await?;
    assert_eq!(desk.context()?.conversations().memory(), memory);

    // The operator has given the relay less memory than it needs.
    desk.set_limits(limited(0))?;
    desk.commit_as(phone, room, Edit::default()).await?;
    assert!(say(&mut desk, phone, room).await?.is_ok());
    desk.check(true)
}

#[tokio::test]
async fn a_channel_has_only_one_name_in_the_network() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let user = desk.user_of(&ann.phones[0])?;
    // Somebody is in an ordinary channel of this name.
    let context = desk.context()?;
    let session = context.domain().session(user).ok_or("no session")?;
    let identity = DomainTestIdentity {
        session_id: session.session_id(),
        user_id: user,
        account_id: session.account_id(),
    };
    let join = || {
        let name = ChannelName::parse("#Lounge")?;
        CanonicalCommand::join(vec![ChannelTarget::new(name, false)])
    };
    let PlanDecision::Mutation(plan) = plan_live(context, identity, &join)? else {
        return Err("the channel cannot be joined".into());
    };
    let applied = context.apply_unstored(plan);
    assert!(applied.is_ok());

    let phone = &mut ann.phones[0];
    let admin = [phone.device().principal];
    let lounge = policy(open_channel("#lounge", &admin));
    let (_, create) = phone.create(&lounge, desk.now());
    assert_eq!(desk.ask_as(phone, &create).await?, Err(Failure::Conflict));
    desk.create(phone, &policy(open_channel("#lounge-2", &admin)))
        .await?;
    Ok(())
}

#[tokio::test]
async fn without_memory_a_client_has_to_come_back() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let bob = desk.add_member(2, 1).await?;
    let talk = direct(&ann, &bob);
    let phone = &mut ann.phones[0];
    let id = desk.create(phone, &talk).await?;
    desk.write_entries(id, 10, 10_000).await?;
    let group = desk.download(phone, id, Item::Group).await??;

    // The relay has the group in its memory. Somebody else needs almost all of it.
    let budget = desk.context()?.backing_budget_for_test();
    let left = u64::try_from(group.len())? / 2;
    let most = usize::try_from(budget.available() - left)?;
    let taken = desk.context()?.reserve_output_backing(most)?;
    let fetch = Fetch {
        conversation: id,
        after: 0,
    };
    assert_eq!(desk.ask_as(phone, &fetch).await?, Err(busy(1_000)));
    assert!(desk.ask_as(phone, &Sync {}).await?.is_ok());
    // It has given up the group for that, but this did not suffice.
    assert!(budget.available() > left);
    drop(taken);
    assert_eq!(desk.ask_as(phone, &fetch).await??.entries.len(), 10);
    assert_eq!(desk.download(phone, id, Item::Group).await??, group);
    Ok(())
}

/// An answer to an edge can wait for its link for long. The last part of the memory is for others.
#[tokio::test]
async fn an_edge_gets_no_long_answer_when_most_of_the_memory_is_in_use() -> TestResult {
    let mut desk = Desk::new()?;
    let mut ann = desk.add_member(1, 1).await?;
    let phone = &mut ann.phones[0];
    let room = policy(open_channel("#room", &[phone.device().principal]));
    let id = desk.create(phone, &room).await?;
    desk.write_entries(id, 10, 10_000).await?;
    let user = desk.user_of(phone)?;
    let fetch = Request::from(Fetch {
        conversation: id,
        after: 0,
    });
    let fetch = fetch.encode()?;

    let budget = desk.context()?.backing_budget_for_test();
    let most = usize::try_from(budget.capacity() / 100 * 80 - budget.charged())?;
    let taken = desk.context()?.reserve_output_backing(most - 8_192)?;
    let for_edge = desk.post_from_edge(user, &fetch)?;
    desk.settle().await?;
    let for_client = desk.post(user, &fetch)?;
    desk.settle().await?;
    drop(taken);
    let again = desk.post_from_edge(user, &fetch)?;
    desk.settle().await?;
    let answers = desk.take_answers();
    assert_eq!(answers.len(), 3);
    for ((number, answer), (request, entries)) in
        answers
            .iter()
            .zip([(for_edge, None), (for_client, Some(10)), (again, Some(10))])
    {
        let answer = Fetch::decode_answer(answer)?.map(|fetched| fetched.entries.len());
        assert_eq!((*number, answer), (request, entries.ok_or(busy(1_000))));
    }
    Ok(())
}
