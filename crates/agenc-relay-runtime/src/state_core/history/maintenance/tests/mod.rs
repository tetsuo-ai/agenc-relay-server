//! Retention cutoffs, bounded deletion, and replay-dependent control lifetime.
#![forbid(unsafe_code)]

use super::super::{CHANNEL_CHARGE, HistoryChannel, HistoryRow, MAX_MESSAGES, MESSAGE_CHARGE};
use super::*;
use crate::budget::MemoryBudget;
use crate::sync::Arc;
use agenc_relay_storage::history_records::{HistoryControlRecord, HistoryRowReference};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::test_support::{StateCoreFixture, varied_entropy};
use agenc_relay_storage::StorageError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn fixture() -> Result<(HistoryState, ChannelInstanceId), RuntimeError> {
    let budget = Arc::new(MemoryBudget::new(67_108_864));
    let id = ChannelInstanceId::from_bytes([1; 16]);
    let control = HistoryControlRecord::empty(id, 1)?;
    let channel = HistoryChannel::new(control, acquire(&budget, CHANNEL_CHARGE)?);
    Ok((
        HistoryState {
            enabled: true,
            coordinator: true,
            default: HistoryPolicy::OneHour,
            budget,
            maximum_messages: MAX_MESSAGES,
            message_count: 0,
            logical_bytes: 0,
            channels: BTreeMap::from([(id, channel)]),
            queries: Arc::new(AtomicUsize::new(0)),
        },
        id,
    ))
}

fn insert(
    history: &mut HistoryState,
    id: ChannelInstanceId,
    sequence: u64,
    expiry: u64,
) -> Result<(), RuntimeError> {
    let channel = history.channels.get_mut(&id).ok_or_else(corrupt)?;
    channel.insert(HistoryRow {
        reference: HistoryRowReference {
            channel_sequence: sequence,
            message_id: [2; 16],
            received_unix_milliseconds: 1,
            expires_unix_milliseconds: expiry,
        },
        logical_bytes: 100,
        _permit: acquire(&history.budget, MESSAGE_CHARGE)?,
    })?;
    channel.control.high_water_sequence = sequence;
    channel.control.retained_message_count += 1;
    channel.control.retained_logical_bytes += 100;
    history.message_count += 1;
    history.logical_bytes += 100;
    Ok(())
}

#[test]
fn purge_deletes_at_most_one_thousand_rows_and_preserves_newer_messages() -> TestResult {
    let (mut history, id) = fixture()?;
    let budget = Arc::clone(&history.budget);
    for sequence in 1..=1_001 {
        insert(&mut history, id, sequence, 100_000)?;
    }
    let (_, purge) = history.prepare_purge(id, 1_002, [4; 32], 0, 1_002)?;
    history.committed(purge)?;
    insert(&mut history, id, 2_000, 100_000)?;
    assert!(!history.purge_complete(id));
    let domain = DomainState::new()?;
    let (writes, first) = history
        .prepare_cleanup(&domain, 1, 2_001)?
        .ok_or("first batch")?;
    assert_eq!(writes.len(), 1_001); // 1,000 deletions and the control postimage.
    history.committed(first)?;
    assert_eq!(history.message_count, 2);
    assert!(!history.purge_complete(id));
    let (writes, last) = history
        .prepare_cleanup(&domain, 1, 2_002)?
        .ok_or("last batch")?;
    assert_eq!(writes.len(), 2);
    history.committed(last)?;
    assert!(history.purge_complete(id));
    assert_eq!(history.message_count, 1);
    assert_eq!(history.logical_bytes, 100);
    assert_eq!(
        history
            .channels
            .get(&id)
            .ok_or("channel")?
            .rows
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        vec![2_000]
    );
    drop(history);
    assert_eq!(budget.charged(), 0);
    Ok(())
}

#[test]
fn expiry_is_inclusive_and_maintenance_continues_with_service_disabled() -> TestResult {
    let (mut history, id) = fixture()?;
    history.enabled = false;
    insert(&mut history, id, 1, 3_600_001)?;
    let domain = DomainState::new()?;
    assert!(history.prepare_cleanup(&domain, 3_600_000, 2)?.is_none());
    let (_, deletion) = history
        .prepare_cleanup(&domain, 3_600_001, 2)?
        .ok_or("expiry")?;
    history.committed(deletion)?;
    assert_eq!(history.message_count, 0);
    assert_eq!(history.logical_bytes, 0);
    assert_eq!(history.budget.charged(), CHANNEL_CHARGE);
    assert!(history.channels.get(&id).ok_or("control")?.rows.is_empty());
    Ok(())
}

/// The owner can change how long new messages are kept.
#[test]
fn a_message_goes_when_its_own_time_is_over() -> TestResult {
    let (mut history, id) = fixture()?;
    for (sequence, expiry) in [(1, 500), (2, 100), (3, 300)] {
        insert(&mut history, id, sequence, expiry)?;
    }
    let domain = DomainState::new()?;
    for (now, left) in [(100, vec![1, 3]), (300, vec![1]), (500, vec![])] {
        assert!(history.prepare_cleanup(&domain, now - 1, 9)?.is_none());
        let (_, deletion) = history.prepare_cleanup(&domain, now, 9)?.ok_or("expiry")?;
        history.committed(deletion)?;
        let channel = history.channels.get(&id).ok_or("channel")?;
        let rows: Vec<_> = channel.rows.keys().copied().collect();
        assert_eq!(rows, left);
    }
    Ok(())
}

#[test]
fn empty_control_waits_for_live_queries_and_nonterminal_results() -> TestResult {
    let (mut history, id) = fixture()?;
    let domain = DomainState::new()?;
    history.queries.store(1, Ordering::Release);
    assert!(history.prepare_cleanup(&domain, 1, 2)?.is_none());
    history.queries.store(0, Ordering::Release);
    history
        .channels
        .get_mut(&id)
        .ok_or("control")?
        .available_results = 1;
    assert!(history.prepare_cleanup(&domain, 1, 2)?.is_none());
    history
        .channels
        .get_mut(&id)
        .ok_or("control")?
        .available_results = 0;
    let (writes, removal) = history.prepare_cleanup(&domain, 1, 2)?.ok_or("reclaim")?;
    assert_eq!(writes.len(), 1);
    history.committed(removal)?;
    assert!(history.channels.is_empty());
    assert_eq!(history.budget.charged(), 0);
    Ok(())
}

#[tokio::test]
async fn rows_that_storage_keeps_for_now_are_deleted_after_a_pause() -> TestResult {
    let (mut history, id) = fixture()?;
    insert(&mut history, id, 1, 1)?;
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let state = fixture.state_mut()?;
    state.context.history = Some(history);
    state.maintain_history();
    assert!(state.context.is_storing(), "the row is too old");
    state.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
    state.maintain_history();
    assert!(!state.context.is_storing(), "others have their turn");

    let later = state.context.now().get() + 1_000;
    state.context.set_monotonic_for_test(later);
    state.step_wake();
    state.maintain_history();
    assert!(state.context.is_storing());
    Ok(())
}

/// A purge does not wait until the clock is right again.
#[tokio::test]
async fn a_clock_that_is_not_trusted_deletes_no_message_for_its_age() -> TestResult {
    let mut fixture = StateCoreFixture::new(vec![0; 4_096])?;
    let state = fixture.state_mut()?;
    let context = &mut state.context;
    let now = context.utc_now()?.get();
    let (mut history, id) = self::fixture()?;
    insert(&mut history, id, 1, (now + 60) * 1_000)?;
    context.history = Some(history);
    context.set_untrusted_wall_for_test(Some(now + 86_400));
    state.maintain_history();
    assert!(
        !state.context.is_storing(),
        "the message is only a minute old"
    );

    let history = state.context.history.as_mut().ok_or("history")?;
    let channel = history.channels.get_mut(&id).ok_or("channel")?;
    channel.control.purge = HistoryPurgeState::Active {
        cutoff_sequence: 1,
        last_scanned_sequence: 0,
        operation_id: [1; 32],
        audit_intent_sequence: 1,
    };
    state.maintain_history();
    assert!(state.context.is_storing(), "the purge goes on");
    Ok(())
}
