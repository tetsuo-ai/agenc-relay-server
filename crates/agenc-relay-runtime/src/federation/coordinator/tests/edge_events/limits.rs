#![forbid(unsafe_code)]

//! How many events the coordinator keeps for an edge.

use super::super::declared_together::linked;
use super::super::stepped_relay::SteppedRelay;
use super::*;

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

#[tokio::test]
async fn an_edge_with_too_many_events_loses_its_link_and_needs_a_snapshot() -> TestResult {
    let bytes = u64::try_from(row(0)?.event_object.len())?;
    for limits in [(1, 1 << 20), (4_096, bytes)] {
        let mut outbox = Outbox::resumed_with_rows(4)?;
        let config = &mut outbox.coordinator.config;
        (config.outbox_objects_per_edge, config.outbox_bytes_per_edge) = limits;
        outbox.deliver(0..1)?;
        assert!(outbox.state()?.live.is_some());
        outbox.deliver(1..2)?;
        outbox.deliver(2..3)?;
        let state = outbox.state()?;
        assert!(state.live.is_none());
        assert!(state.outbox.snapshot_required);
        assert_eq!(state.outbox.unacked.len(), 2, "nothing more is kept");
        assert_eq!(state.outbox.reserved_next, 3);
        assert_eq!(outbox.coordinator.counters().violations, 1);
    }
    Ok(())
}

/// The batch says itself that the edge needs a snapshot, and leaves the event out.
#[tokio::test]
async fn a_change_whose_event_has_no_room_is_stored_in_one_batch() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut origin = Origin::new(61);
    let opened = async {
        declare(&mut edge, &mut origin, false).await?;
        open_session(&mut edge, &mut origin, "june", &mut Vec::new()).await
    };
    let (session, user) = relay.serve(opened).await?;
    relay.coordinator.config.outbox_objects_per_edge = 2;
    let (rows, _) = relay.rows(TableId::EdgeOutbox, 32)?;
    // The edge confirms nothing from now on.
    for (name, kept) in [("One", 1), ("Two", 2), ("Three", 2)] {
        let batches = relay.batches;
        let setname = said(session, &format!("SETNAME :{name}"));
        request(&mut edge, &mut origin, &setname).await?;
        relay.settle().await?;
        assert_eq!(relay.batches, batches + 1, "{name}");
        assert_eq!(relay.rows(TableId::EdgeOutbox, 32)?.0, rows + kept);
        let state = relay.coordinator.peers.get(&edge.server_id);
        let state = state.ok_or("peer")?;
        assert_eq!(state.outbox.snapshot_required, name == "Three");
        assert_eq!(state.live.is_some(), name != "Three");
        origin.sequence += 1;
    }
    let session = relay.core.context_mut()?.domain().session(user);
    let name = session.ok_or("session")?.display_name().as_str().to_owned();
    assert_eq!(name, "Three");
    Ok(())
}

#[tokio::test]
async fn that_an_edge_needs_a_snapshot_is_stored_once() -> TestResult {
    let mut outbox = Outbox::with_rows(1)?;
    outbox.coordinator.config.outbox_objects_per_edge = 0;
    outbox.deliver(0..1)?;
    outbox.coordinator.continue_work(outbox.core.context_mut()?);
    assert!(matches!(
        outbox.coordinator.pending,
        Some(PendingCommit::OutboxRequired { peer: PEER })
    ));
    outbox.store().await?;
    let stored = resync_read_peer(&mut outbox.core, PEER).await?;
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

/// The edge has stored the snapshot, but the link ends before it hears that it is active.
#[tokio::test]
async fn a_snapshot_is_of_no_use_when_the_events_after_it_are_gone() -> TestResult {
    for is_active in [false, true] {
        let mut outbox = Outbox::with_rows(0)?;
        outbox.connect()?;
        outbox.resume(0, DeliveryCursor::Empty)?;
        outbox.store().await?;
        let snapshot = outbox.state()?.snapshot.as_mut().ok_or("no snapshot")?;
        snapshot.ready = true;
        let identity = snapshot.identity;
        let ready = || FederationFrame::SnapshotReady {
            coordinator_server_id: COORDINATOR,
            identity,
        };
        if is_active {
            outbox.frame(ready())?;
            outbox.store().await?;
        }
        outbox.coordinator.config.outbox_objects_per_edge = 0;
        let events = vec![event_for(PEER, identity.projection_generation)];
        outbox::deliver(&mut outbox.coordinator, outbox.core.context_mut()?, events);
        assert!(outbox.state()?.live.is_none());

        outbox.connect()?;
        outbox.frame(ready())?;
        // It stores first that the events are gone.
        outbox.store().await?;
        outbox.store().await?;
        let answer = outbox.next_frame().await?;
        assert!(matches!(answer, FederationFrame::ResumeSnapshot { .. }));
    }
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
