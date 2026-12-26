//! The lines of a long answer keep their memory until its last page or its deadline.

#![forbid(unsafe_code)]

use super::*;
use crate::state_core::timers::{TimerHeap, TimerKind};
use agenc_relay_types::ChannelName;

/// 26 people in 20 channels, and one of them who asks for the names of all.
pub(in crate::federation::coordinator) fn fixture() -> TestResult<(StateCoreFixture, Question)> {
    let mut fixture = StateCoreFixture::new(vec![7; 256])?;
    let context = fixture.context_mut()?;
    context.use_default_limits_for_test();
    let names = (0..20)
        .map(|index| format!("#quota{index}"))
        .collect::<Vec<_>>();
    let channels = names
        .iter()
        .map(|name| ChannelName::parse(name))
        .collect::<Result<Vec<_>, _>>()?;
    let mut first = None;
    for seed in 1..=26 {
        let user = test_support::seed_session(context, seed, &format!("Paged{seed}"), None)?;
        first.get_or_insert(user);
        let PlanDecision::Mutation(plan) = test_support::plan_live(context, user, &|| {
            CanonicalCommand::join(
                channels
                    .iter()
                    .map(|name| agenc_relay_domain::ChannelTarget::new(name.clone(), false))
                    .collect(),
            )
        })?
        else {
            return Err("JOIN fixture plan".into());
        };
        test_support::apply_live_plan(context, plan)?;
    }
    let user = first.ok_or("query requester")?;
    let line = format!("NAMES {}", names.join(","));
    let question = Question::new(context, user, &line, &|| {
        CanonicalCommand::names(channels.clone())
    })?;
    Ok((fixture, question))
}

fn cursor(page: &Page) -> TestResult<[u8; 32]> {
    match page.arm {
        ResultArm::ReplyPage {
            next_cursor: Some(cursor),
            ..
        } => Ok(cursor),
        _ => Err("expected a retained successor".into()),
    }
}

fn usage(context: &StateCoreContext) -> (u64, u64, u64) {
    let usage = context.sessions().queue_snapshot();
    (
        usage.query_snapshots(),
        usage.query_rows(),
        usage.query_bytes(),
    )
}

#[test]
fn a_directory_query_owner_lasts_through_its_final_page() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    let mut queries = queries();
    let first = question.first_page(&mut queries, context)?;
    let cursor = cursor(&first)?;
    let reserved = usage(context);
    assert_eq!((reserved.0, reserved.1), (1, 540));
    assert_eq!(first.replies.len(), 19);
    drop(first);
    assert_eq!(usage(context), reserved);
    let final_page = question.next_page(&mut queries, context, cursor)?;
    assert_eq!(final_page.replies.len(), 21);
    assert_eq!(queries.live_cursors(), 0);
    assert_eq!(usage(context), reserved);
    drop(queries);
    assert_eq!(usage(context), reserved);
    drop(final_page);
    assert_eq!(usage(context), (0, 0, 0));
    Ok(())
}

impl Queries {
    /// The next page of every answer fails.
    pub(in crate::federation::coordinator) fn break_answers(&mut self) {
        let sizes = self.retained.values_mut().flat_map(|rest| &mut rest.sizes);
        sizes.for_each(|size| size.encoded = usize::MAX);
    }
}

#[test]
fn an_answer_ends_when_its_next_page_fails() -> TestResult {
    let too_long = crate::query_pages::MAX_PAGE_BYTES + 1;
    for (bytes, reason) in [
        (too_long, DomainError::ServerBusy),
        (usize::MAX, DomainError::InvariantViolation),
    ] {
        let (mut fixture, question) = fixture()?;
        let context = fixture.context_mut()?;
        let mut queries = queries();
        let first = question.first_page(&mut queries, context)?;
        let cursor = cursor(&first)?;
        drop(first);
        let retained = queries.retained.get_mut(&cursor).ok_or("the rest")?;
        retained.sizes.first_mut().ok_or("the next line")?.encoded = bytes;
        let next = queries.next_page(context, &question.identity, RELAY, cursor);
        assert!(matches!(next, Err(error) if error == reason), "{bytes}");
        assert_eq!(queries.live_cursors(), 0);
        assert_eq!(usage(context), (0, 0, 0));
    }
    Ok(())
}

/// The state has changed since the question was planned.
#[test]
fn a_question_that_does_not_fit_the_state_is_a_failure_of_the_relay() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    test_support::seed_session(context, 99, "Latecomer", None)?;
    let page = question.first_page(&mut queries(), context);
    assert!(matches!(page, Err(DomainError::InvariantViolation)));
    Ok(())
}

#[test]
fn a_quiet_directory_cursor_expires_and_a_stale_timer_cannot_expire_its_replacement() -> TestResult
{
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    let mut queries = queries();
    let first = question.first_page(&mut queries, context)?;
    drop(first);
    let deadline = MonotonicTick::from_ticks(60_010);
    let entry = context
        .timers_mut()
        .pop_due(deadline)
        .ok_or("expiry timer")?;
    assert_eq!(entry.kind, TimerKind::DirectoryQueryExpiry);
    assert!(queries.timer_fired(context, entry));
    assert_eq!(queries.live_cursors(), 0);
    assert_eq!(usage(context), (0, 0, 0));
    drop(question.first_page(&mut queries, context)?);
    assert!(queries.timer_fired(context, entry));
    assert_eq!(queries.live_cursors(), 1);
    assert_eq!(usage(context).0, 1);
    Ok(())
}

/// Lets the timers fire that are due now. Returns how many answers are left.
fn left_at(queries: &mut Queries, context: &mut StateCoreContext, second: u64) -> usize {
    context.set_monotonic_for_test(second * 1_000);
    let now = context.now();
    while let Some(entry) = context.timers_mut().pop_due(now) {
        assert!(queries.timer_fired(context, entry));
    }
    queries.retained.len()
}

#[test]
fn every_answer_goes_when_nobody_has_asked_for_more_of_it_for_a_minute() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    let mut queries = queries();
    for begin in [100, 140] {
        assert!(left_at(&mut queries, context, begin) < 2);
        drop(question.first_page(&mut queries, context)?);
    }
    for (second, left) in [(159, 2), (160, 1), (199, 1), (200, 0)] {
        assert_eq!(left_at(&mut queries, context, second), left, "{second}");
    }
    assert_eq!(usage(context), (0, 0, 0));
    Ok(())
}

#[test]
fn an_answer_goes_after_ten_minutes_also_if_somebody_still_reads_it() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    let mut queries = queries();
    assert_eq!(left_at(&mut queries, context, 100), 0);
    let mut page = question.first_page(&mut queries, context)?;
    // From now on each line fills a page.
    let sizes = queries
        .retained
        .values_mut()
        .flat_map(|rest| &mut rest.sizes);
    sizes.for_each(|size| size.encoded = crate::query_pages::MAX_PAGE_BYTES / 2);
    for step in 1..=10 {
        assert_eq!(left_at(&mut queries, context, 100 + step * 59), 1);
        page = question.next_page(&mut queries, context, cursor(&page)?)?;
    }
    drop(page);
    assert_eq!(left_at(&mut queries, context, 699), 1);
    assert_eq!(left_at(&mut queries, context, 700), 0);
    assert_eq!(usage(context), (0, 0, 0));
    Ok(())
}

#[test]
fn a_directory_query_refused_by_the_timer_ceiling_returns_all_query_usage() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    *context.timers_mut() = TimerHeap::with_ceiling(0);
    let mut queries = queries();
    assert!(matches!(
        question.first_page(&mut queries, context),
        Err(DomainError::ServerBusy)
    ));
    assert_eq!(queries.live_cursors(), 0);
    assert_eq!(usage(context), (0, 0, 0));
    *context.timers_mut() = TimerHeap::new();
    drop(question.first_page(&mut queries, context)?);
    assert_eq!(queries.live_cursors(), 1);
    Ok(())
}

#[test]
fn directory_preparation_refuses_real_backing_exhaustion_and_refunds_its_slot() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    drop(
        context
            .query_reservations(question.user())
            .reserve_snapshot(1, 0)?,
    );
    let held = remaining_backing(context);
    let mut queries = queries();
    assert!(matches!(
        question.first_page(&mut queries, context),
        Err(DomainError::ServerBusy)
    ));
    assert_eq!(queries.live_cursors(), 0);
    assert_eq!(usage(context), (0, 0, 0));
    drop(held);
    drop(question.first_page(&mut queries, context)?);
    assert_eq!(usage(context).0, 1);
    Ok(())
}

#[test]
fn a_directory_rejection_releases_only_its_exact_successor_owner() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    let mut queries = queries();
    let first = question.first_page(&mut queries, context)?;
    let Page {
        replies, receipt, ..
    } = first;
    drop(replies);
    let receipt = receipt.ok_or("query receipt")?;
    let old_cursor = receipt.successor.ok_or("successor")?;
    drop(question.first_page(&mut queries, context)?);
    assert_eq!(usage(context).0, 2);
    queries.reject_page(receipt, context.now());
    assert_eq!(usage(context).0, 1);
    assert!(!queries.cursors.contains(&old_cursor));
    assert_eq!(queries.live_cursors(), 1);
    drop(queries);
    assert_eq!(usage(context), (0, 0, 0));
    Ok(())
}

/// Takes all the memory that is left.
fn remaining_backing(context: &StateCoreContext) -> Vec<crate::budget::MemoryPermit> {
    let port = context.backing_reservations();
    let sizes = (12..=29).rev().map(|power| (1_usize << power) - 256);
    let held = sizes.filter_map(|size| port.reserve(size).ok()).collect();
    assert!(port.reserve(1).is_err());
    held
}

fn available_backing(context: &StateCoreContext) -> u64 {
    let held = remaining_backing(context);
    held.iter().map(crate::budget::MemoryPermit::bytes).sum()
}

#[test]
fn empty_directory_trees_keep_their_backing_until_the_query_owner_drops() -> TestResult {
    let (mut fixture, question) = fixture()?;
    let context = fixture.context_mut()?;
    // The shared ledger's own empty metadata is independent of these two trees.
    drop(
        context
            .query_reservations(question.user())
            .reserve_snapshot(1, 0)?,
    );
    let before = available_backing(context);
    let mut queries = queries();
    let page = question.first_page(&mut queries, context)?;
    let next = cursor(&page)?;
    drop(page);
    drop(question.next_page(&mut queries, context, next)?);
    assert_eq!(usage(context), (0, 0, 0));
    assert_eq!(queries.live_cursors(), 0);
    let empty = available_backing(context);
    assert!(
        empty < before,
        "empty BTree roots still own allocated backing"
    );
    let Page {
        replies, receipt, ..
    } = question.first_page(&mut queries, context)?;
    drop(replies);
    queries.reject_page(receipt.ok_or("query receipt")?, context.now());
    assert_eq!(usage(context), (0, 0, 0));
    assert_eq!(available_backing(context), empty);
    drop(question.first_page(&mut queries, context)?);
    queries.expire(MonotonicTick::from_ticks(60_010));
    assert_eq!(usage(context), (0, 0, 0));
    assert_eq!(available_backing(context), empty);
    drop(queries);
    assert_eq!(available_backing(context), before);
    Ok(())
}
