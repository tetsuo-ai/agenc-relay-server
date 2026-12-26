#![forbid(unsafe_code)]

//! How many events the coordinator keeps for an edge.

use super::super::declared_together::linked;
use super::super::lost_snapshots::session as session_of;
use super::super::stepped_relay::SteppedRelay;
use super::*;
use crate::state_core::fanout::FanoutRequest;

fn event_for(target: ServerId, projection_generation: u64) -> OutboundEvent {
    OutboundEvent {
        target,
        projection_generation,
        delivery_sequence: 0,
        event_id: event_id(0),
        object_id: FederationHash32::from_bytes([62; 32]),
        encoded: vec![1; 128],
    }
}

#[tokio::test]
async fn an_event_for_an_unknown_edge_or_another_generation_is_dropped() -> TestResult {
    let mut outbox = Outbox::resumed_with_rows(0)?;
    let events = vec![event_for(STRANGER, 1), event_for(PEER, 2)];
    outbox::deliver(&mut outbox.coordinator, outbox.core.context_mut()?, events);
    assert_eq!(
        outbox.coordinator.counters(),
        CoordinatorCounters::default()
    );
    let state = outbox.state()?;
    assert!(state.live.is_some());
    assert_eq!(
        (state.outbox.unacked.len(), state.outbox.reserved_next),
        (0, 0)
    );
    Ok(())
}

#[tokio::test]
async fn the_events_of_an_edge_that_is_away_are_kept() -> TestResult {
    let mut outbox = Outbox::with_rows(2)?;
    outbox.deliver(0..2)?;
    let state = &outbox.state()?.outbox;
    assert_eq!((state.unacked.len(), state.reserved_next), (2, 2));
    assert_eq!(outbox.coordinator.counters().events_sent, 0);
    Ok(())
}

/// The name of a client changes, and the coordinator keeps the event for its edge or not. Returns
/// how many events and bytes it keeps now.
async fn rename(
    relay: &mut SteppedRelay,
    edge: &mut Edge,
    origin: &mut Origin,
    session: SessionId,
    name: &str,
) -> TestResult<(u64, u64)> {
    let batches = relay.batches;
    let setname = said(session, &format!("SETNAME :{name}"));
    request(edge, origin, &setname).await?;
    relay.settle().await?;
    origin.sequence += 1;
    assert_eq!(relay.batches, batches + 1, "{name}");
    let outbox = &relay.coordinator.peers.get(&edge.server_id);
    let outbox = &outbox.ok_or("peer")?.outbox;
    Ok((u64::try_from(outbox.unacked.len())?, outbox.unacked_bytes))
}

/// The batch with the change says that the edge needs a snapshot, and leaves the event out.
#[tokio::test]
async fn an_edge_with_too_many_events_loses_its_link_and_needs_a_snapshot() -> TestResult {
    for counts_bytes in [false, true] {
        let (mut relay, mut edge) = SteppedRelay::start()?;
        linked(&mut relay, &mut edge).await?;
        let mut origin = Origin::new(61);
        let opened = async {
            declare(&mut edge, &mut origin, false).await?;
            open_session(&mut edge, &mut origin, "june", &mut Vec::new()).await
        };
        let (session, user) = relay.serve(opened).await?;

        // The edge confirms nothing from now on, and there is room for two events.
        let one = rename(&mut relay, &mut edge, &mut origin, session, "One").await?;
        assert_eq!(one.0, 1);
        let config = &mut relay.coordinator.config;
        if counts_bytes {
            config.outbox_bytes_per_edge = 2 * one.1;
        } else {
            config.outbox_objects_per_edge = 2;
        }
        outbox::sync_budgets(&relay.coordinator, relay.core.context_mut()?);
        let two = rename(&mut relay, &mut edge, &mut origin, session, "Two").await?;
        assert_eq!(two, (2, 2 * one.1));
        let rows = relay.rows(TableId::EdgeOutbox, 32)?;
        assert_eq!(relay.coordinator.counters().violations, 0);
        let six = rename(&mut relay, &mut edge, &mut origin, session, "Six").await?;
        assert_eq!(six, two);
        edge.expect_closed().await?;
        let state = relay.coordinator.peers.get(&edge.server_id);
        assert!(state.ok_or("peer")?.outbox.snapshot_required);
        assert_eq!(relay.coordinator.counters().violations, 1);
        let user = relay.core.context_mut()?.domain().session(user);
        let name = user.ok_or("session")?.display_name().as_str().to_owned();
        assert_eq!(name, "Six");

        // Nothing more is kept for the edge, after a start neither.
        for number in [1, 2] {
            let context = relay.core.context_mut()?;
            let plan = session_of(context, edge.server_id, number)?;
            let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
            assert!(staged.is_ok());
            relay.store().await?;
            assert_eq!(relay.rows(TableId::EdgeOutbox, 32)?, rows);
            let stored = read_peer(&mut relay.core, edge.server_id).await?;
            assert!(stored.snapshot_required);
            relay.restart()?;
        }
    }
    Ok(())
}

/// The configuration can allow fewer events than what is stored.
#[tokio::test]
async fn that_an_edge_needs_a_snapshot_is_stored_once() -> TestResult {
    let mut outbox = Outbox::with_rows(2)?;
    outbox.coordinator.config.outbox_objects_per_edge = 1;
    outbox.core.restore_coordinator(&mut outbox.coordinator)?;
    outbox.coordinator.continue_work(outbox.core.context_mut()?);
    assert!(matches!(
        outbox.coordinator.pending,
        Some(PendingCommit::OutboxRequired { peer: PEER })
    ));
    outbox.store().await?;
    let stored = read_peer(&mut outbox.core, PEER).await?;
    assert!(stored.snapshot_required);
    outbox.coordinator.continue_work(outbox.core.context_mut()?);
    assert!(outbox.coordinator.pending.is_none());

    outbox.connect()?;
    outbox.resume(1, DeliveryCursor::Empty)?;
    outbox.store().await?;
    let answer = outbox.next_frame().await?;
    assert!(matches!(answer, FederationFrame::ResumeSnapshot { .. }));
    assert!(!outbox.state()?.outbox.snapshot_required);
    Ok(())
}

#[tokio::test]
async fn a_batch_waits_until_the_open_one_is_stored() -> TestResult {
    let mut outbox = Outbox::with_rows(0)?;
    outbox.state()?.outbox.dirty = true;
    let Outbox {
        core, coordinator, ..
    } = &mut outbox;
    let context = core.context_mut()?;
    coordinator
        .stage_rows(
            context,
            Vec::new(),
            PendingCommit::SnapshotRows { peer: PEER },
            Some(PEER),
        )
        .map_err(|error| format!("stage: {error:?}"))?;
    let refused = coordinator.stage_rows(
        context,
        Vec::new(),
        PendingCommit::OutboxRequired { peer: PEER },
        Some(PEER),
    );
    assert!(matches!(refused, Err(RuntimeError::LimitExceeded)));
    // Somebody else's batch counts as well.
    coordinator.pending = None;
    coordinator.continue_work(context);
    assert!(coordinator.pending.is_none());
    assert!(context.is_storing());
    Ok(())
}
