//! Messages are captured, retained and purged under one channel's retention policy.
#![forbid(unsafe_code)]

use super::*;
use crate::test_support::StateCoreFixture;
use agenc_relay_domain::{
    ChannelModes, ChannelNameValue, DurableChannel, NicknameValue, Principal, Role,
};
use agenc_relay_types::{MessageId, MonotonicTick, UserId, UtcSecond};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn channel() -> TestResult<(DomainState, DurableChannel)> {
    let mut domain = DomainState::new();
    let (owner, _) = agenc_relay_testkit::create_account(&mut domain, 1, 1)?;
    let channel = DurableChannel {
        channel_id: ChannelInstanceId::from_bytes([1; 16]),
        name: ChannelNameValue::parse("#history")?,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Registered,
        creator: Principal::Account(owner),
        created_at: UtcSecond::from_unix_seconds(1),
        revision: domain.revision(),
        modes: ChannelModes::default(),
        key_verifier: None,
        member_limit: None,
        topic: None,
        memberships: Vec::new(),
        role_grants: vec![(owner, Role::Owner)],
        bans: Vec::new(),
        exceptions: Vec::new(),
        invite_exceptions: Vec::new(),
        invites: Vec::new(),
        history: HistoryPolicy::Off,
        admin_quarantined: false,
    };
    Ok((domain, channel))
}

fn message(channel: &DurableChannel) -> TestResult<HistoryMessageRecord> {
    Ok(HistoryMessageRecord {
        channel_id: channel.channel_id,
        channel_sequence: channel.revision.get(),
        message_id: MessageId::from_bytes([2; 16]),
        received_unix_milliseconds: 1_250,
        expires_unix_milliseconds: 3_601_250,
        retention_seconds: 3_600,
        channel_name: channel.name.clone(),
        sender: SourceView {
            user_id: UserId::from_bytes([3; 16]),
            nickname: NicknameValue::parse("Sender")?,
            public_cloak: agenc_relay_testkit::deterministic_cloak(4)?,
            account_label: None,
        },
        kind: MessageKind::Privmsg,
        tags: Vec::new(),
        body: "retained plaintext".into(),
    })
}

fn restored(domain: &DomainState, channel: &DurableChannel) -> TestResult<DomainState> {
    Ok(DomainState::restore(
        domain.revision(),
        domain.durable_accounts().collect(),
        Vec::new(),
        vec![channel.clone()],
        MonotonicTick::from_ticks(0),
        UtcSecond::from_unix_seconds(0),
    )?)
}

#[tokio::test]
async fn message_channels_need_a_listed_registered_channel() -> TestResult {
    let (domain, base) = channel()?;
    let intent = MutationContext::default();
    let mut unlisted = base.clone();
    unlisted.visibility = Visibility::Unlisted;
    let live = restored(&domain, &unlisted)?;
    let plan = live.plan_account_service_checkpoint()?;
    let input = CaptureInput {
        domain: &live,
        plan: &plan,
        intent: &intent,
        accepting_generation: 1,
    };
    assert!(
        validate_message_channel(&input, live.channel(base.channel_id).ok_or("channel")?).is_err()
    );
    let mut quarantined = restored(&domain, &base)?;
    quarantined.admin_quarantine_channel(base.channel_id)?;
    let plan = quarantined.plan_account_service_checkpoint()?;
    let input = CaptureInput {
        domain: &quarantined,
        plan: &plan,
        intent: &intent,
        accepting_generation: 1,
    };
    assert!(
        validate_message_channel(
            &input,
            quarantined.channel(base.channel_id).ok_or("channel")?
        )
        .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn policy_changes_are_detected_field_by_field() -> TestResult {
    let (domain, base) = channel()?;
    let live = restored(&domain, &base)?;
    assert!(!policy_changed(&live, &base));
    let mut persistence = base.clone();
    persistence.persistence = PersistencePolicy::Ephemeral;
    assert!(policy_changed(&live, &persistence));
    let mut quarantined = base.clone();
    quarantined.admin_quarantined = true;
    assert!(policy_changed(&live, &quarantined));
    Ok(())
}

#[tokio::test]
async fn admitted_messages_advance_the_high_water_mark_and_changes_apply_exactly() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    fixture.context_mut()?.enable_history_for_test(true);
    let history = fixture.context_mut()?.history.as_mut().ok_or("history")?;
    let (_, channel) = channel()?;
    let revision = channel.revision.get();
    let mut pending = HistoryMutation::new();
    history.admit_message(&mut pending, message(&channel)?, &mut Vec::new(), revision)?;
    history.committed(pending)?;

    let mut repeated = HistoryMutation::new();
    assert!(
        history
            .admit_message(&mut repeated, message(&channel)?, &mut Vec::new(), revision)
            .is_err(),
        "a sequence at or below the high-water mark is corrupt"
    );

    let unknown_deletion = || -> TestResult<HistoryMutation> {
        let mut pending = HistoryMutation::new();
        pending.changes.insert(
            channel.channel_id,
            ChannelChange {
                control: HistoryControlRecord::empty(channel.channel_id, revision)?,
                new_control_permit: None,
                rows: Vec::new(),
                deleted: vec![999],
                remove_control: false,
            },
        );
        Ok(pending)
    };
    assert!(history.committed(unknown_deletion()?).is_err());

    let permit = history.budget.try_acquire(MESSAGE_CHARGE)?;
    let mut duplicate = HistoryMutation::new();
    duplicate.changes.insert(
        channel.channel_id,
        ChannelChange {
            control: HistoryControlRecord::empty(channel.channel_id, revision)?,
            new_control_permit: None,
            rows: vec![HistoryRow {
                reference: row_reference(&message(&channel)?),
                logical_bytes: 1,
                _permit: permit,
            }],
            deleted: Vec::new(),
            remove_control: false,
        },
    );
    assert!(history.committed(duplicate).is_err());

    let mut removal = HistoryMutation::new();
    removal.changes.insert(
        channel.channel_id,
        ChannelChange {
            control: HistoryControlRecord::empty(channel.channel_id, revision)?,
            new_control_permit: None,
            rows: Vec::new(),
            deleted: Vec::new(),
            remove_control: true,
        },
    );
    assert!(
        history.committed(removal).is_err(),
        "a control with retained rows cannot be removed"
    );
    Ok(())
}

/// The rows of a purge go after it is stored. A message can come before that.
#[tokio::test]
async fn a_purged_message_does_not_hold_back_the_time_of_the_next_one() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    fixture.context_mut()?.enable_history_for_test(true);
    let history = fixture.context_mut()?.history.as_mut().ok_or("history")?;
    let (_, channel) = channel()?;
    let (id, revision) = (channel.channel_id, channel.revision.get());
    let mut pending = HistoryMutation::new();
    history.admit_message(&mut pending, message(&channel)?, &mut Vec::new(), revision)?;
    history.committed(pending)?;
    let received = UtcMillisecond::from_unix_milliseconds(1_250);
    assert_eq!(history.last_message_at(id), Some(received));

    let (_, purge) = history.prepare_purge(id, revision + 1, [4; 32], 0, revision + 1)?;
    history.committed(purge)?;
    assert!(!history.purge_complete(id));
    assert_eq!(history.last_message_at(id), None);
    Ok(())
}

#[tokio::test]
async fn a_visibility_change_counts_as_a_policy_change() -> TestResult {
    let (domain, base) = channel()?;
    let live = restored(&domain, &base)?;
    let mut unlisted = base.clone();
    unlisted.visibility = Visibility::Unlisted;
    assert!(policy_changed(&live, &unlisted));
    let mut retained = base.clone();
    retained.history = HistoryPolicy::Off;
    assert!(!policy_changed(&live, &retained));
    Ok(())
}

#[tokio::test]
async fn a_channel_at_its_message_or_byte_ceiling_admits_nothing_more() -> TestResult {
    for is_full_of_messages in [true, false] {
        let mut fixture = StateCoreFixture::new(Vec::new())?;
        fixture.context_mut()?.enable_history_for_test(true);
        let history = fixture.context_mut()?.history.as_mut().ok_or("history")?;
        let (messages, bytes) = if is_full_of_messages {
            (history.maximum_messages / CHANNEL_SHARE, 0)
        } else {
            (0, MAX_CHANNEL_BYTES)
        };
        let (_, channel) = channel()?;
        let revision = channel.revision.get();
        let mut pending = HistoryMutation::new();
        history.admit_message(&mut pending, message(&channel)?, &mut Vec::new(), revision)?;
        history.committed(pending)?;
        let retained = history
            .channels
            .get_mut(&channel.channel_id)
            .ok_or("retained channel")?;
        retained.control.retained_message_count = messages;
        retained.control.retained_logical_bytes = bytes;
        let mut next = message(&channel)?;
        next.channel_sequence = revision + 1;
        next.message_id = MessageId::from_bytes([5; 16]);
        let mut pending = HistoryMutation::new();
        assert_eq!(
            history
                .admit_message(&mut pending, next, &mut Vec::new(), revision + 1)
                .err(),
            Some(RuntimeError::LimitExceeded),
            "{messages} messages"
        );
    }
    Ok(())
}

/// Its messages have at most a quarter of the database, and never more than 1 GiB.
#[tokio::test]
async fn a_full_history_refuses_more_messages_and_nothing_else() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    fixture.context_mut()?.enable_history_for_test(true);
    let history = fixture.context_mut()?.history.as_mut().ok_or("history")?;
    let nothing = HistoryMutation::new();
    let mut message = HistoryMutation::new();
    message.added_rows = 1;
    message.added_bytes = 1;
    history.maximum_messages = 9;
    for (count, bytes, database_max_bytes, has_room) in [
        (8, 255, 1_024, true),
        (9, 0, 1_024, false),
        (0, 256, 1_024, false),
        (0, MAX_TOTAL_BYTES - 1, 1 << 40, true),
        (0, MAX_TOTAL_BYTES, 1 << 40, false),
    ] {
        history.message_count = count;
        history.logical_bytes = bytes;
        let admitted = history.require_room(&message, database_max_bytes);
        assert_eq!(admitted.is_ok(), has_room, "{count}, {bytes} bytes");
        history.require_room(&nothing, database_max_bytes)?;
    }
    Ok(())
}

#[tokio::test]
async fn one_channel_cannot_take_the_place_of_all_others() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    fixture.context_mut()?.enable_history_for_test(true);
    let history = fixture.context_mut()?.history.as_mut().ok_or("history")?;
    history.maximum_messages = 2 * CHANNEL_SHARE;
    let (_, base) = channel()?;
    let mut sequence = 0;
    let mut kept = Vec::new();
    for seed in 1..=5 {
        for _ in 0..3 {
            sequence += 1;
            let mut next = message(&base)?;
            next.channel_id = ChannelInstanceId::from_bytes([seed; 16]);
            next.channel_sequence = sequence;
            let mut pending = HistoryMutation::new();
            let admitted = history
                .admit_message(&mut pending, next, &mut Vec::new(), sequence)
                .and_then(|()| history.require_room(&pending, u64::MAX));
            match admitted {
                Ok(()) => {
                    history.committed(pending)?;
                    kept.push(seed);
                }
                Err(error) => assert_eq!(error, RuntimeError::LimitExceeded),
            }
        }
    }
    // The fifth channel comes too late: there is no room in the whole network.
    assert_eq!(kept, [1, 1, 2, 2, 3, 3, 4, 4]);
    Ok(())
}
