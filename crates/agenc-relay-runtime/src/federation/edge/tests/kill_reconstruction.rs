#![forbid(unsafe_code)]

//! Whatever an edge has stored when it is killed can be read again.

use super::*;
use agenc_relay_storage::{InitialStorageRecord, TableId};

use crate::federation::edge::EdgeRestoreStep;
use crate::state_core::timers::TimerHeap;

fn live_edge(context: &mut StateCoreContext) -> TestResult<(EdgeFederation, LinkQueue)> {
    *context.timers_mut() = TimerHeap::new();
    let mut edge = resync_edge();
    let (handle, queue) = link_queue(1 << 20);
    edge.live = Some(LiveLink {
        link: LinkId::new(1),
        handle,
        coordinator: COORDINATOR_DATABASE,
    });
    edge.installed = Some(COORDINATOR_DATABASE);
    edge.phase = Phase::Active;
    Ok((edge, queue))
}

/// Restores another edge from the rows that are stored now. It must know what this one knows.
fn assert_restored(edge: &EdgeFederation, fixture: &StateCoreFixture) -> TestResult {
    let mut restored = resync_edge();
    fixture.restore_edge_state(&mut restored)?;
    assert_eq!(restored.cursor, edge.cursor);
    assert!(
        restored.replica.entries().collect::<Vec<_>>()
            == edge.replica.entries().collect::<Vec<_>>()
    );
    Ok(())
}

/// One session projection record under a seed-derived identity.
fn load_session(seed: u8, nickname: &str) -> TestResult<SessionRecord> {
    session_record(
        SessionId::from_bytes([seed; 16]),
        UserId::from_bytes([seed; 16]),
        nickname,
        1,
        seed,
    )
}

/// Builds one delivered projection event at `sequence`.
fn delivered(
    event: &ProjectedEvent,
    sequence: u64,
) -> TestResult<(
    agenc_relay_federation_wire::EventDescriptor,
    AssembledObject,
)> {
    let event_id = EventId::from_bytes([u8::try_from(sequence % 200)?.saturating_add(20); 16]);
    let header = EventHeader {
        network_id: NETWORK,
        target_server_id: EDGE,
        projection_generation: 1,
        coordinator_state_generation: sequence.saturating_add(10),
        delivery_sequence: sequence,
        event_id,
        event_kind: event.kind(),
    };
    let arm = event_arm_object(event).map_err(|error| format!("event arm: {error:?}"))?;
    let bytes = header.build(&arm)?.encode_canonical()?;
    let descriptor = agenc_relay_federation_wire::EventDescriptor {
        target_server_id: EDGE,
        delivery_sequence: sequence,
        event_id,
        object_id: federation_object_id(bytes.as_slice()),
    };
    let mut assembler = FragmentAssembler::new();
    for fragment in split_fragments(descriptor.object_id, bytes.as_slice())? {
        let frame = FederationFrame::Event {
            descriptor,
            fragment,
        };
        let (_, key) = carrier_of(&frame).map_err(LinkCloseReason::label)?;
        if let AssemblyProgress::Complete(object) =
            assembler.admit(key, frame.fragment().ok_or("fragment")?, 0)?
        {
            return Ok((descriptor, object));
        }
    }
    Err("event did not assemble".into())
}

/// The events are stored in batches of different sizes, and the edge could be killed after each.
#[tokio::test]
async fn an_edge_that_is_killed_knows_everything_that_it_has_stored() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let (mut edge, _queue) = live_edge(fixture.context_mut()?)?;
    let mut sequence = 0_u64;
    for size in [1, 2, 16, 1, 28] {
        for _ in 0..size {
            let seed = u8::try_from(sequence)?.saturating_add(100);
            let nickname = format!("seat{seed}");
            let record = load_session(seed, &nickname)?;
            let event = ProjectedEvent::SessionVisible(SessionEventView {
                source: source(record.user_id, &nickname, seed)?,
                home_projection: Some(record),
                channels: Vec::new(),
            });
            let (descriptor, object) = delivered(&event, sequence)?;
            events::receive(&mut edge, descriptor, &object, None)
                .map_err(|error| format!("event {sequence}: {error:?}"))?;
            sequence = sequence.saturating_add(1);
        }
        assert!(edge.continue_work(fixture.context_mut()?).is_empty());
        fixture.commit_staged_batch().await?;
        assert!(edge.batch_applied(fixture.context_mut()?).is_empty());
        assert!(!edge.has_work());
        assert_restored(&edge, &fixture)
            .map_err(|error| format!("after {sequence} events: {error}"))?;
    }
    assert_eq!(edge.replica.entry_count(), 48);
    Ok(())
}

/// A coordinator row that names a pending projection generation, with no
/// marker row for that generation. The restore cannot prove which projection
/// the generation held, so it must refuse, and the refusal must say so.
fn peer_row_naming_a_pending_generation() -> TestResult<Vec<InitialStorageRecord>> {
    use agenc_relay_storage::federation_records::{
        FederationPeerRecord, PEER_RECORD_KIND, PeerPhase, peer_key,
    };
    let record = FederationPeerRecord {
        server_incarnation: *HUB_INCARNATION.as_bytes(),
        recovery_epoch: *COORDINATOR_EPOCH.as_bytes(),
        phase: PeerPhase::Suspended,
        projection_generation: 1,
        next_delivery_sequence: 0,
        cursor: None,
        active_entry_count: 0,
        pending_generation: Some(2),
        snapshot_required: true,
        quarantined: false,
    };
    let value = agenc_relay_storage::PersistentRecordValue::new(
        TableId::FederationPeer,
        PEER_RECORD_KIND,
        1,
        0,
        None,
        Vec::new(),
        record.encode()?,
    )?
    .encode()?;
    Ok(vec![InitialStorageRecord::new(
        TableId::FederationPeer,
        peer_key(COORDINATOR)?,
        1,
        value,
    )?])
}

#[tokio::test]
async fn a_refused_edge_restore_names_the_reconstruction_and_the_record_family() -> TestResult {
    let fixture = StateCoreFixture::with_registration_router_and_records(
        varied_entropy(),
        peer_row_naming_a_pending_generation()?,
    )?;
    let mut edge = resync_edge();
    let refusal = fixture
        .restore_edge_refusal(&mut edge)?
        .err()
        .ok_or("the restore accepted a pending generation it cannot prove")?;
    assert_eq!(refusal.step, EdgeRestoreStep::ProjectionInstall);
    assert_eq!(
        refusal.error,
        RuntimeError::Storage(agenc_relay_storage::StorageError::StaleState)
    );
    assert_eq!(
        crate::daemon::DaemonError::from(refusal).to_string(),
        "runtime startup failed: edge federation restore at edge-projection-install refused the \
         recovered state: storage owner failed: storage state is stale or inconsistent",
    );
    Ok(())
}
