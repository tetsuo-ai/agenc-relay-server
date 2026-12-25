//! An edge that the configuration does not name any more ends at the next start.
#![forbid(unsafe_code)]

use super::declared_together::linked;
use super::old_generations::start_over;
use super::quarantine::command;
use super::retention::{DAY, held, sweep, visit};
use super::stepped_relay::SteppedRelay;
use super::*;

const ANOTHER_EDGE: ServerId = ServerId::from_bytes([57; 16]);

#[tokio::test]
async fn the_clients_and_the_rows_of_a_removed_edge_go() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    let start = held(&mut relay, &[])?;
    linked(&mut relay, &mut edge).await?;
    let mut visitors = Vec::new();
    for seed in 60..63 {
        visitors.push(Box::pin(visit(&mut relay, &mut edge, seed)).await?);
    }
    relay.restart_with(ANOTHER_EDGE)?;
    relay.settle().await?;
    for visitor in &visitors {
        let (_, user) = visitor.session.ok_or("session")?;
        assert!(!relay.has_session(user)?);
    }
    assert!(relay.core.rows_of_generations()?.is_empty());

    relay.step(DAY).await?;
    sweep(&mut relay).await?;
    // The row of the edge itself stays: it can be configured again.
    let mut left = held(&mut relay, &visitors)?;
    left.all_rows -= 1;
    assert_eq!(left, start);
    Ok(())
}

#[tokio::test]
async fn a_removed_edge_does_not_count_and_gets_no_link() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    relay.restart_with(ANOTHER_EDGE)?;
    relay.settle().await?;
    assert_eq!(relay.coordinator.federation_stats(), [1, 0, 0, 0, 0, 0]);
    let links = relay.coordinator.links();
    assert_eq!(links, [(ANOTHER_EDGE, PeerLink::Down)].into());
    let mut answer = command(&mut relay, edge.server_id, true)?;
    assert_eq!(answer.try_recv()?, Err(AdminCoreFailure::InvalidTarget));

    edge.establish().await?;
    relay.settle().await?;
    let state = relay.coordinator.peers.get(&edge.server_id);
    assert!(state.ok_or("peer")?.live.is_none());
    Ok(())
}

#[tokio::test]
async fn an_edge_that_is_configured_again_takes_clients() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    Box::pin(visit(&mut relay, &mut edge, 60)).await?;
    relay.restart_with(ANOTHER_EDGE)?;
    relay.settle().await?;
    relay.restart_with(edge.server_id)?;
    relay.settle().await?;
    relay.serve(start_over(&mut edge)).await?;
    let visitor = Box::pin(visit(&mut relay, &mut edge, 61)).await?;
    let (_, user) = visitor.session.ok_or("session")?;
    assert!(relay.has_session(user)?);
    Ok(())
}
