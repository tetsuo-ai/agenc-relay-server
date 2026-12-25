//! An operator locks an edge out and lets it in again.
#![forbid(unsafe_code)]

use agenc_relay_storage::StorageError;
use tokio::sync::oneshot;

use super::declared_together::linked;
use super::old_generations::start_over;
use super::retention::visit;
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::state_core::AdminCoreResult;

const STRANGER: ServerId = ServerId::from_bytes([99; 16]);

/// What an operator sees of the link to the edge.
pub(super) fn link(relay: &SteppedRelay, edge: &Edge) -> TestResult<PeerLink> {
    let links = relay.coordinator.links();
    Ok(links.get(&edge.server_id).copied().ok_or("no link")?)
}

/// Gives the command. Nothing is stored yet.
pub(super) fn command(
    relay: &mut SteppedRelay,
    peer: ServerId,
    is_locked_out: bool,
) -> TestResult<oneshot::Receiver<AdminCoreResult>> {
    let (reply, answer) = oneshot::channel();
    let context = relay.core.context_mut()?;
    let coordinator = &mut relay.coordinator;
    coordinator.set_quarantine(context, peer, is_locked_out, reply);
    Ok(answer)
}

/// Gives the command and stores it, but nothing that follows from it.
async fn obey(relay: &mut SteppedRelay, edge: &Edge, is_locked_out: bool) -> TestResult {
    let mut answer = command(relay, edge.server_id, is_locked_out)?;
    relay.store().await?;
    assert_eq!(answer.try_recv()?, Ok(()));
    Ok(())
}

/// Lets a client of the edge work, so that the coordinator has a lot of the edge.
async fn with_a_client() -> TestResult<(SteppedRelay, Edge, UserId)> {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let client = Box::pin(visit(&mut relay, &mut edge, 60)).await?;
    let (_, user) = client.session.ok_or("session")?;
    assert!(relay.has_session(user)?);
    Ok((relay, edge, user))
}

#[tokio::test]
async fn a_command_that_cannot_be_carried_out_says_why() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    for is_locked_out in [true, false] {
        let mut answer = command(&mut relay, STRANGER, is_locked_out)?;
        assert_eq!(answer.try_recv()?, Err(AdminCoreFailure::InvalidTarget));
    }
    for is_locked_out in [true, false] {
        // It is not as the command wants it, but a batch is open.
        let mut first = command(&mut relay, edge.server_id, is_locked_out)?;
        let mut second = command(&mut relay, edge.server_id, is_locked_out)?;
        assert_eq!(second.try_recv()?, Err(AdminCoreFailure::Busy));
        relay.store().await?;
        assert_eq!(first.try_recv()?, Ok(()));
        let mut again = command(&mut relay, edge.server_id, is_locked_out)?;
        assert_eq!(again.try_recv()?, Err(AdminCoreFailure::NothingToDo));
        relay.settle().await?;
    }
    Ok(())
}

#[tokio::test]
async fn nothing_happens_before_the_command_is_stored() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut answer = command(&mut relay, edge.server_id, true)?;
    assert!(answer.try_recv().is_err());
    assert_eq!(link(&relay, &edge)?, PeerLink::Up);
    relay.store().await?;
    assert_eq!(answer.try_recv()?, Ok(()));
    assert_eq!(link(&relay, &edge)?, PeerLink::Quarantined);
    assert_eq!(edge.queue.ended().await, LinkCloseReason::Refused);
    // The edge has done nothing wrong.
    assert_eq!(relay.coordinator.counters().violations, 0);
    Ok(())
}

#[tokio::test]
async fn a_command_that_storage_refuses_changes_nothing() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    for is_locked_out in [true, false] {
        let before = link(&relay, &edge)?;
        let mut answer = command(&mut relay, edge.server_id, is_locked_out)?;
        let core = relay.core.state_mut()?;
        core.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
        relay.coordinator.batch_rejected(relay.core.context_mut()?);
        let failure = AdminCoreFailure::StorageUnavailable;
        assert_eq!(answer.try_recv()?, Err(failure));
        assert_eq!(link(&relay, &edge)?, before);
        obey(&mut relay, &edge, is_locked_out).await?;
        relay.settle().await?;
    }
    Ok(())
}

/// No time passes: an edge that is only away has two minutes to come back.
#[tokio::test]
async fn an_edge_that_is_locked_out_loses_its_clients_at_once() -> TestResult {
    let (mut relay, mut edge, user) = Box::pin(with_a_client()).await?;
    obey(&mut relay, &edge, true).await?;
    relay.settle().await?;
    assert!(!relay.has_session(user)?);
    assert_eq!(relay.coordinator.federation_stats(), [1, 0, 1, 0, 0, 0]);
    edge.establish().await?;
    relay.settle().await?;
    assert_eq!(edge.queue.ended().await, LinkCloseReason::Refused);
    assert_eq!(link(&relay, &edge)?, PeerLink::Quarantined);
    Ok(())
}

#[tokio::test]
async fn a_relay_that_died_goes_on_with_a_quarantine() -> TestResult {
    let (mut relay, mut edge, user) = Box::pin(with_a_client()).await?;
    obey(&mut relay, &edge, true).await?;
    assert!(relay.has_session(user)?, "this comes with the next batch");
    relay.core.context_mut()?.discard_pending_for_test();
    relay.restart()?;
    relay.settle().await?;
    assert!(!relay.has_session(user)?);
    assert_eq!(link(&relay, &edge)?, PeerLink::Quarantined);
    edge.establish().await?;
    relay.settle().await?;
    assert_eq!(edge.queue.ended().await, LinkCloseReason::Refused);

    // What the end of its clients has stored about the edge still says that it is locked out.
    relay.restart()?;
    assert_eq!(link(&relay, &edge)?, PeerLink::Quarantined);
    Ok(())
}

#[tokio::test]
async fn a_quarantine_ends_nothing_of_an_edge_that_has_nothing() -> TestResult {
    let (mut relay, edge) = SteppedRelay::start()?;
    obey(&mut relay, &edge, true).await?;
    for _ in 0..2 {
        let batches = relay.batches;
        relay.settle().await?;
        assert_eq!(relay.batches, batches);
        relay.restart()?;
    }
    Ok(())
}

/// The copy of the edge is as good as before, but its clients have to connect again.
#[tokio::test]
async fn an_edge_that_is_let_in_again_gets_a_new_copy() -> TestResult {
    let (mut relay, mut edge, _) = Box::pin(with_a_client()).await?;
    obey(&mut relay, &edge, true).await?;
    relay.settle().await?;
    obey(&mut relay, &edge, false).await?;
    relay.settle().await?;
    assert_eq!(link(&relay, &edge)?, PeerLink::Down);

    edge.establish().await?;
    edge.last_ack = None;
    let answer = relay.serve(synchronize(&mut edge, &mut [])).await?;
    assert!(matches!(answer, FederationFrame::ResumeSnapshot { .. }));
    relay.serve(start_over(&mut edge)).await?;
    assert_eq!(link(&relay, &edge)?, PeerLink::Up);
    let client = Box::pin(visit(&mut relay, &mut edge, 61)).await?;
    let (_, user) = client.session.ok_or("session")?;
    assert!(relay.has_session(user)?);
    Ok(())
}
