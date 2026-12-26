//! A relay starts again after a crash. The clients that were connected to it are gone.
#![forbid(unsafe_code)]

use agenc_relay_domain::SessionSeed;
use agenc_relay_storage::StorageError;

use super::support::{Harness, Role, TestResult};
use super::*;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::session::MAX_ENDED;
use crate::test_support::remote_session_seed;

const EDGE: ServerId = ServerId::from_bytes([90; 16]);

/// Stores the session of a guest who is connected to this server.
pub(super) async fn store_session(
    harness: &mut Harness,
    home: ServerId,
    number: u8,
) -> TestResult<UserId> {
    let context = harness.fixture.context_mut()?;
    let identity = ServerId::from_bytes([number; 16]);
    let guest = remote_session_seed(context, identity, &format!("guest{number}"))?;
    let session = SessionSeed {
        home_server_id: home,
        ..guest
    };
    let user = session.user_id;
    let plan = context.domain().plan_session_opened(session)?;
    let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
    staged.map_err(|_| "the session was refused")?;
    harness.settle().await?;
    Ok(user)
}

/// A relay that finds so many sessions when it starts.
async fn start_with_lost_sessions(count: usize) -> TestResult<Harness> {
    let mut harness = Harness::new(Role::Hosted)?;
    let own = harness.router.config.server_id;
    for number in 1..=count {
        store_session(&mut harness, own, u8::try_from(number)?).await?;
    }
    harness.router.startup(harness.fixture.context_mut()?);
    Ok(harness)
}

fn users(harness: &mut Harness) -> TestResult<Vec<UserId>> {
    let context = harness.fixture.context_mut()?;
    Ok(context.domain().session_user_ids().collect())
}

fn open_sessions(harness: &mut Harness) -> TestResult<usize> {
    Ok(users(harness)?.len())
}

/// The clients of an edge may still be connected. A relay that has no edges any more ends their
/// sessions too.
#[tokio::test]
async fn a_start_ends_every_session_that_is_not_one_of_an_edge() -> TestResult {
    for (role, has_edges) in [
        (Role::Coordinator, true),
        (Role::Hosted, false),
        (Role::Edge, false),
    ] {
        let mut harness = Harness::new(role)?;
        let own = harness.router.config.server_id;
        let here = store_session(&mut harness, own, 1).await?;
        let there = store_session(&mut harness, EDGE, 2).await?;
        harness.router.startup(harness.fixture.context_mut()?);
        harness.settle().await?;
        let context = harness.fixture.context_mut()?;
        assert!(!context.is_storing());
        assert!(context.domain().session(here).is_none());
        let stays = context.domain().session(there).is_some();
        assert_eq!(stays, has_edges, "{role:?}");
    }
    Ok(())
}

/// The limits may be lower than they were in the last run, and the end of a session makes room.
#[tokio::test]
async fn lost_sessions_end_although_the_database_is_above_its_limits() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let own = harness.router.config.server_id;
    store_session(&mut harness, own, 1).await?;
    harness.fixture.state_mut()?.fill_fixture_database();
    harness.router.startup(harness.fixture.context_mut()?);
    harness.settle().await?;
    assert_eq!(open_sessions(&mut harness)?, 0);
    Ok(())
}

/// The lines of clients wait while something is being stored.
#[tokio::test]
async fn nobody_comes_in_before_the_last_lost_session_has_ended() -> TestResult {
    let mut harness = start_with_lost_sessions(MAX_ENDED + 12).await?;
    for left in [12, 0] {
        assert!(harness.fixture.context_mut()?.is_storing());
        harness.settle().await?;
        assert_eq!(open_sessions(&mut harness)?, left);
    }
    assert!(!harness.fixture.context_mut()?.is_storing());
    Ok(())
}

/// Has the staged batch refused. Returns whether the next one is staged.
fn refuse(harness: &mut Harness, error: StorageError) -> TestResult<bool> {
    let state = harness.fixture.state_mut()?;
    state.reject_fixture_batch_before_submission(error)?;
    let context = state.context_mut();
    harness.router.batch_rejected(context, None, error);
    harness.router.batch_settled(context);
    Ok(context.is_storing())
}

#[tokio::test]
async fn a_batch_that_was_too_large_is_tried_again_at_once_with_half_as_much() -> TestResult {
    let mut harness = start_with_lost_sessions(100).await?;
    for _ in 0..2 {
        assert!(refuse(&mut harness, StorageError::LimitExceeded)?);
    }
    // The channels of the others are not that large.
    for left in [100 - 25, 100 - 25 - 50, 0] {
        harness.settle().await?;
        assert_eq!(open_sessions(&mut harness)?, left);
    }
    assert!(!harness.fixture.context_mut()?.is_storing());
    Ok(())
}

/// The disk may have no room for a while. And if storage never takes the end of one session, the
/// others still end.
#[tokio::test]
async fn others_have_their_turn_when_not_even_one_session_can_end() -> TestResult {
    let mut harness = start_with_lost_sessions(3).await?;
    let lost = users(&mut harness)?;
    let no_room = StorageError::DatabaseRejected;
    assert!(refuse(&mut harness, no_room)?);
    for _ in 0..2 {
        assert!(!refuse(&mut harness, no_room)?);
        let state = harness.fixture.state_mut()?;
        let context = state.context_mut();
        context.set_monotonic_for_test(context.now().get() + 1_000);
        state.step_wake();
        harness.router.batch_settled(state.context_mut());
        assert!(state.context_mut().is_storing());
    }
    harness.settle().await?;
    assert_eq!(users(&mut harness)?, lost[..2]);
    harness.settle().await?;
    assert_eq!(open_sessions(&mut harness)?, 0);
    Ok(())
}

/// Ends the session of somebody on an edge. Returns whether there is one.
fn remove(harness: &mut Harness, user: UserId) -> TestResult<bool> {
    let context = harness.fixture.context_mut()?;
    Ok(harness.router.remove_user_of_edge(context, user))
}

/// An operator does not see that the first command is still being carried out.
#[tokio::test]
async fn a_user_of_an_edge_can_be_removed_twice() -> TestResult {
    let mut harness = Harness::new(Role::Coordinator)?;
    let first = store_session(&mut harness, EDGE, 1).await?;
    let second = store_session(&mut harness, EDGE, 2).await?;
    for user in [first, second, second] {
        assert!(remove(&mut harness, user)?);
    }
    for left in [1, 0] {
        harness.settle().await?;
        assert_eq!(open_sessions(&mut harness)?, left);
    }
    assert!(!harness.fixture.context_mut()?.is_storing());
    assert!(harness.router.ended.is_empty());
    assert!(!remove(&mut harness, second)?);
    Ok(())
}

/// The end of its connection ends its session too.
#[tokio::test]
async fn a_client_of_the_coordinator_is_no_user_of_an_edge() -> TestResult {
    let mut harness = Harness::new(Role::Coordinator)?;
    let own = harness.router.config.server_id;
    let user = store_session(&mut harness, own, 1).await?;
    assert!(!remove(&mut harness, user)?);
    assert!(!harness.fixture.context_mut()?.is_storing());
    Ok(())
}
