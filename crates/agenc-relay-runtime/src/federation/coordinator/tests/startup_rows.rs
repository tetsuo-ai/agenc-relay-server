#![forbid(unsafe_code)]

//! What the stored rows of a coordinator restore, and which of them refuse the start.

use agenc_relay_domain::federation::OriginKey;
use agenc_relay_federation_wire::{CanonicalEncode, OriginRecord, federation_object_id};
use agenc_relay_storage::federation_records::{
    FederationOriginRecord, ORIGIN_RECORD_KIND, OUTBOX_EVENT_KIND, OriginRowStatus,
    OutboxEventRecord, PROJECTION_MARKER_KIND, ProjectionGenerationState, ProjectionMarkerRecord,
    origin_key, outbox_key, projection_marker_key,
};
use agenc_relay_types::OriginId;

use super::*;

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);
const ORIGIN: OriginId = OriginId::from_bytes([71; 16]);

type OriginEdit = fn(&mut OriginRecord, &mut FederationOriginRecord);

fn sealed(
    table: TableId,
    kind: u16,
    key: agenc_relay_storage::StoredKey,
    generation: u64,
    body: Vec<u8>,
) -> TestResult<InitialStorageRecord> {
    let value =
        PersistentRecordValue::new(table, kind, 1, generation, None, Vec::new(), body)?.encode()?;
    Ok(InitialStorageRecord::new(table, key, 1, value)?)
}

/// An origin row stored under the honest key, its object edited before sealing.
fn origin_row(edit: OriginEdit) -> TestResult<InitialStorageRecord> {
    let mut object = OriginRecord {
        network_id: NETWORK,
        home_server_id: PEER,
        server_incarnation: INCARNATION,
        origin_id: ORIGIN,
        generation: 0,
        session: None,
        account: None,
    };
    let mut row = FederationOriginRecord {
        origin_object_id: [0; 32],
        origin_object: Vec::new(),
        next_sequence: 1,
        status: OriginRowStatus::Live,
    };
    edit(&mut object, &mut row);
    let honest_hash = row.origin_object_id == [0; 32];
    row.origin_object = object.to_object()?.encode_canonical()?.as_slice().to_vec();
    if honest_hash {
        row.origin_object_id = *federation_object_id(&row.origin_object).as_bytes();
    }
    sealed(
        TableId::FederationOrigin,
        ORIGIN_RECORD_KIND,
        origin_key(PEER, INCARNATION, *ORIGIN.as_bytes())?,
        0,
        row.encode()?,
    )
}

/// Starts a coordinator over these rows.
fn boot(
    rows: Vec<InitialStorageRecord>,
    configure: fn(&mut FederationCoordinator),
) -> TestResult<(StateCoreFixture, FederationCoordinator)> {
    let mut fixture =
        StateCoreFixture::with_registration_router_and_records(varied_entropy(), rows)?;
    let mut coordinator = standalone_coordinator(PEER);
    configure(&mut coordinator);
    fixture.restore_coordinator(&mut coordinator)?;
    Ok((fixture, coordinator))
}

fn restored_origin(coordinator: &FederationCoordinator) -> bool {
    coordinator
        .origins
        .origin(&OriginKey {
            home_server_id: PEER,
            server_incarnation: INCARNATION,
            origin_id: ORIGIN,
        })
        .is_some()
}

#[tokio::test]
async fn an_origin_row_that_disagrees_with_its_key_refuses_the_start() -> TestResult {
    let edits: [OriginEdit; 5] = [
        |object, _| object.network_id = NetworkId::from_bytes([99; 32]),
        |object, _| object.home_server_id = ServerId::from_bytes([99; 16]),
        |object, _| object.server_incarnation = ServerIncarnation::from_bytes([99; 16]),
        |object, _| object.origin_id = OriginId::from_bytes([99; 16]),
        |_, row| row.origin_object_id = [99; 32],
    ];
    for edit in edits {
        let mut fixture = StateCoreFixture::with_registration_router_and_records(
            varied_entropy(),
            vec![origin_row(edit)?],
        )?;
        let mut coordinator = standalone_coordinator(PEER);
        let refusal = fixture
            .restore_coordinator_rows(&mut coordinator)?
            .err()
            .ok_or("a contradicting row was accepted")?;
        assert_eq!(refusal.table, TableId::FederationOrigin);
        assert!(!restored_origin(&coordinator));
    }
    let (_fixture, coordinator) = boot(vec![origin_row(|_, _| {})?], |_| {})?;
    assert!(restored_origin(&coordinator));
    Ok(())
}

fn marker_row(
    generation: u64,
    state: ProjectionGenerationState,
    token: Option<[u8; 32]>,
) -> TestResult<InitialStorageRecord> {
    let body = ProjectionMarkerRecord {
        state,
        state_generation: 4,
        entry_count: 0,
        entry_bytes: 0,
        digest: [5; 32],
        snapshot_token: token,
        recovery_epoch: [34; 16],
    }
    .encode()?;
    sealed(
        TableId::EdgeProjection,
        PROJECTION_MARKER_KIND,
        projection_marker_key(PEER, generation)?,
        generation,
        body,
    )
}

/// The peer checkpoint of an edge whose active projection is generation one.
fn peer_row() -> TestResult<InitialStorageRecord> {
    let body = FederationPeerRecord {
        server_incarnation: *INCARNATION.as_bytes(),
        recovery_epoch: [0; 16],
        phase: PeerPhase::Suspended,
        projection_generation: 1,
        next_delivery_sequence: 0,
        cursor: None,
        active_entry_count: 0,
        pending_generation: None,
        snapshot_required: false,
        quarantined: false,
    }
    .encode()?;
    sealed(
        TableId::FederationPeer,
        PEER_RECORD_KIND,
        peer_key(PEER)?,
        0,
        body,
    )
}

#[tokio::test]
async fn only_the_active_marker_of_the_current_generation_restores_a_ready_identity() -> TestResult
{
    let ignored = [
        marker_row(7, ProjectionGenerationState::Active, Some([6; 32]))?,
        marker_row(1, ProjectionGenerationState::Pending, Some([6; 32]))?,
        marker_row(1, ProjectionGenerationState::Active, None)?,
    ];
    for row in ignored {
        let (_fixture, coordinator) = boot(vec![peer_row()?, row], |_| {})?;
        let state = coordinator.peers.get(&PEER).ok_or("peer")?;
        assert_eq!(state.ready_identity, None);
        assert!(!state.quarantined);
    }
    let row = marker_row(1, ProjectionGenerationState::Active, Some([6; 32]))?;
    let (_fixture, coordinator) = boot(vec![peer_row()?, row], |_| {})?;
    let state = coordinator.peers.get(&PEER).ok_or("peer")?;
    let identity = state.ready_identity.ok_or("ready identity")?;
    assert_eq!(identity.projection_generation, 1);
    assert_eq!(identity.state_generation, 4);
    Ok(())
}

/// One retained ordinary event of projection generation zero at `sequence`.
fn retained_outbox_row(sequence: u64) -> TestResult<InitialStorageRecord> {
    let event = presence_event(UserId::from_bytes([62; 16]))?;
    let event_id = EventId::from_bytes([u8::try_from(sequence % 200)? + 60; 16]);
    let header = EventHeader {
        network_id: NETWORK,
        target_server_id: PEER,
        projection_generation: 0,
        coordinator_state_generation: 1,
        delivery_sequence: sequence,
        event_id,
        event_kind: event.kind(),
    };
    let arm = crate::federation::codec::events::event_arm_object(&event)
        .map_err(|error| format!("{error:?}"))?;
    let bytes = header.build(&arm)?.encode_canonical()?.as_slice().to_vec();
    let body = OutboxEventRecord {
        event_id: *event_id.as_bytes(),
        event_object_id: *federation_object_id(&bytes).as_bytes(),
        event_object: bytes,
    }
    .encode()?;
    sealed(
        TableId::EdgeOutbox,
        OUTBOX_EVENT_KIND,
        outbox_key(PEER, 0, sequence)?,
        0,
        body,
    )
}

#[tokio::test]
async fn a_peer_row_that_requires_a_snapshot_restores_that_requirement() -> TestResult {
    let record = FederationPeerRecord {
        server_incarnation: *INCARNATION.as_bytes(),
        recovery_epoch: [0; 16],
        phase: PeerPhase::Suspended,
        projection_generation: 1,
        next_delivery_sequence: 0,
        cursor: None,
        active_entry_count: 0,
        pending_generation: None,
        snapshot_required: true,
        quarantined: false,
    };
    let row = sealed(
        TableId::FederationPeer,
        PEER_RECORD_KIND,
        peer_key(PEER)?,
        0,
        record.encode()?,
    )?;
    let (_fixture, coordinator) = boot(vec![row], |_| {})?;
    let state = coordinator.peers.get(&PEER).ok_or("peer")?;
    assert!(state.outbox.snapshot_required);
    assert_eq!(state.projection_generation, 1);
    Ok(())
}

#[tokio::test]
async fn retained_outbox_bytes_over_the_ceiling_require_a_snapshot_at_startup() -> TestResult {
    let rows = vec![
        restored_peer_record(PEER, INCARNATION, PeerPhase::Ready)?,
        retained_outbox_row(0)?,
        retained_outbox_row(1)?,
    ];
    let (_fixture, coordinator) = boot(rows, |coordinator| {
        coordinator.config.outbox_objects_per_edge = 512;
        coordinator.config.outbox_bytes_per_edge = 1;
    })?;
    let state = coordinator.peers.get(&PEER).ok_or("peer")?;
    assert!(
        state.outbox.snapshot_required,
        "retained bytes over the ceiling fence the outbox"
    );
    assert!(state.outbox.dirty);
    Ok(())
}

/// The batch that says that an event is deleted deletes its row.
#[tokio::test]
async fn a_start_refuses_the_row_of_an_event_that_is_deleted() -> TestResult {
    let body = FederationPeerRecord {
        server_incarnation: *INCARNATION.as_bytes(),
        recovery_epoch: [0; 16],
        phase: PeerPhase::Ready,
        projection_generation: 0,
        next_delivery_sequence: 1,
        cursor: Some(
            agenc_relay_storage::federation_records::DeliveryCursorRecord {
                delivery_sequence: 0,
                event_id: [60; 16],
            },
        ),
        active_entry_count: 0,
        pending_generation: None,
        snapshot_required: false,
        quarantined: false,
    }
    .encode()?;
    let peer = sealed(
        TableId::FederationPeer,
        PEER_RECORD_KIND,
        peer_key(PEER)?,
        0,
        body,
    )?;
    let refused = boot(vec![peer, retained_outbox_row(0)?], |_| {});
    let error = refused.err().ok_or("the row was taken")?.to_string();
    assert!(error.contains("EdgeOutbox"), "{error}");
    Ok(())
}
