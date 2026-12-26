//! A snapshot begins a new projection generation for an edge. The rows of the one before it go.
#![forbid(unsafe_code)]

use agenc_relay_domain::federation::EdgeStanding;

use super::declared_together::linked;
use super::lost_snapshots::{ask_for, go_on, say_ready, session};
use super::retention::visit;
use super::stepped_relay::SteppedRelay;
use super::*;
use crate::state_core::fanout::FanoutRequest;

/// The edge comes back, does not know any more how far it had come, and gets a snapshot. The
/// clients that it had are gone.
pub(super) async fn start_over(edge: &mut Edge) -> TestResult {
    edge.close().await?;
    edge.buffered_events.clear();
    let snapshot = ask_for(edge).await?;
    go_on(edge, snapshot).await
}

pub(super) fn generations(relay: &SteppedRelay) -> TestResult<Vec<u64>> {
    Ok(relay.core.rows_of_generations()?.into_keys().collect())
}

#[tokio::test]
async fn a_snapshot_lets_the_rows_from_before_it_go() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    for generation in 1..4 {
        let seed = 60 + u8::try_from(generation)?;
        Box::pin(visit(&mut relay, &mut edge, seed)).await?;
        assert_eq!(generations(&relay)?, [generation]);
        relay.serve(start_over(&mut edge)).await?;
        assert_eq!(generations(&relay)?, [generation + 1]);
        assert!(!relay.coordinator.has_idle_work());
    }
    assert_eq!(relay.coordinator.counters().violations, 0);
    Ok(())
}

/// An edge comes back with a copy that the coordinator does not know. The snapshot for it is
/// stored, and the rows from before are still there.
async fn come_back(relay: &mut SteppedRelay, edge: &mut Edge, known: u64) -> TestResult {
    edge.close().await?;
    edge.establish().await?;
    edge.frame(FederationFrame::Resume {
        coordinator_server_id: COORDINATOR,
        projection_generation: known,
        cursor: agenc_relay_federation_wire::DeliveryCursor::Empty,
    })
    .await?;
    relay.take_in()?;
    relay.store().await
}

#[tokio::test]
async fn the_old_rows_of_every_edge_go() -> TestResult {
    let (mut relay, mut edges) = SteppedRelay::with_edges([56, 57])?;
    for (edge, seed) in edges.iter_mut().zip(60..) {
        linked(&mut relay, edge).await?;
        Box::pin(visit(&mut relay, edge, seed)).await?;
    }
    for edge in &mut edges {
        come_back(&mut relay, edge, 7).await?;
    }
    assert_eq!(generations(&relay)?, [1, 8]);
    relay.settle().await?;
    assert_eq!(generations(&relay)?, [8]);
    Ok(())
}

/// A client of the edge joins a channel that the others are in.
async fn join(edge: &mut Edge, seed: u8) -> TestResult {
    let mut origin = Origin::new(seed);
    declare(edge, &mut origin, false).await?;
    let nickname = format!("member-{seed}");
    let events = &mut Vec::new();
    let (session, ..) = open_session(edge, &mut origin, &nickname, events).await?;
    request(edge, &mut origin, &said(session, "JOIN #room")).await?;
    let joined = answer(edge, events).await?;
    assert!(joined.says("JOIN"), "{:?}", joined.lines);
    Ok(())
}

#[tokio::test]
async fn an_edge_that_is_being_ended_gets_no_new_rows() -> TestResult {
    const CLIENTS: u8 = 3;
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    for seed in 1..=CLIENTS {
        Box::pin(relay.serve(join(&mut edge, seed))).await?;
    }
    edge.close().await?;
    relay.settle().await?;
    let state = relay.coordinator.peers.get_mut(&edge.server_id);
    let state = state.ok_or("peer")?;
    state.fence_pending = true;
    state.ended_at_once = 1;
    let context = relay.core.context_mut()?;
    relay.coordinator.continue_background(context);
    for _ in 0..=CLIENTS {
        relay.store().await?;
        assert_eq!(generations(&relay)?, [1]);
    }
    relay.settle().await?;
    assert!(generations(&relay)?.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_start_forgets_the_generations_that_the_last_run_has_left() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    Box::pin(visit(&mut relay, &mut edge, 60)).await?;
    come_back(&mut relay, &mut edge, 7).await?;
    assert_eq!(generations(&relay)?, [1, 8]);

    relay.restart()?;
    let projector = relay.core.context_mut()?.federation().ok_or("projector")?;
    let has_entries = |standing: &EdgeStanding| standing.entry_count() > 0;
    assert!(
        !projector
            .index()
            .edge(edge.server_id)
            .is_some_and(has_entries)
    );
    relay.settle().await?;
    assert_eq!(generations(&relay)?, [8]);
    // The edge has not got that snapshot, and gets another one.
    edge.projection_generation = 7;
    relay.serve(start_over(&mut edge)).await?;
    assert_eq!(generations(&relay)?, [9]);
    Ok(())
}

/// The storage refuses a snapshot. Something happens, and the coordinator is started again before
/// it makes another one.
#[tokio::test]
async fn an_edge_gets_no_events_from_before_its_snapshot() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    edge.close().await?;
    edge.establish().await?;
    edge.frame(FederationFrame::Resume {
        coordinator_server_id: COORDINATOR,
        projection_generation: 1,
        cursor: agenc_relay_federation_wire::DeliveryCursor::At {
            delivery_sequence: 9,
            event_id: EventId::from_bytes([0; 16]),
        },
    })
    .await?;
    relay.take_in()?;
    relay.refuse_batch()?;
    edge.expect_closed().await?;
    let context = relay.core.context_mut()?;
    let plan = session(context, edge.server_id, 1)?;
    let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
    assert!(staged.is_ok());
    relay.store().await?;
    relay.restart()?;

    let snapshot = relay.serve(ask_for(&mut edge)).await?;
    say_ready(&edge, snapshot).await?;
    let active = relay.serve(edge.next_frame()).await?;
    assert!(matches!(active, FederationFrame::SnapshotActive { .. }));
    relay.restart()?;
    relay.settle().await?;
    let state = relay.coordinator.peers.get(&edge.server_id).ok_or("peer")?;
    assert_eq!(state.projection_generation, snapshot.projection_generation);
    assert!(state.outbox.unacked.is_empty());
    Ok(())
}
