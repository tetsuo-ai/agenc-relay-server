//! Each stored row is judged against its own key and the rows before it.
#![forbid(unsafe_code)]

use agenc_relay_federation_wire::{CanonicalEncode, EventHeader, federation_object_id};
use agenc_relay_storage::federation_records::{
    DeliveryCursorRecord, OUTBOX_EVENT_KIND, OutboxEventRecord, origin_key, outbox_key, peer_key,
    projection_marker_key, request_result_key,
};
use agenc_relay_types::{EventId, NetworkId};

use super::*;
use crate::bridge::crypto::ChannelKeyVerifierRecord;
use crate::federation::coordinator::CoordinatorConfig;
use crate::test_support::{TestResult, presence_event};

const NETWORK: NetworkId = NetworkId::from_bytes([31; 32]);
const COORDINATOR: ServerId = ServerId::from_bytes([32; 16]);
const PEER: ServerId = ServerId::from_bytes([50; 16]);
const STRANGER: ServerId = ServerId::from_bytes([99; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

fn owner() -> FederationCoordinator {
    FederationCoordinator::new(
        CoordinatorConfig {
            network_id: NETWORK,
            server_id: COORDINATOR,
            server_name: "server.example".into(),
            recovery_epoch: RecoveryEpoch::from_bytes([34; 16]),
            query_cursor_key: [21; 32],
            process_nonce: [22; 16],
            outbox_bytes_per_edge: 1 << 20,
            outbox_objects_per_edge: 1,
        },
        &[crate::federation::PeerIdentity::new(
            PEER,
            "edge.example",
            [9; 32],
            [8; 32],
        )],
        std::sync::Arc::new(crate::test_support::TestChannelKeyVerifier),
        ChannelKeyVerifierRecord::new([7; 16], [1; 32]),
    )
}

/// Takes one row over, for a node without users.
fn take_over(
    coordinator: &mut FederationCoordinator,
    table: TableId,
    key: &StoredKey,
    row: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    let mut context = RestoreContext {
        domain: &DomainState::new(),
        projector: &mut FederationProjector::new(NETWORK, COORDINATOR),
        history: None,
    };
    admit(coordinator, &mut context, table, key, row)
}

fn value(table: TableId, kind: u16, body: Vec<u8>) -> TestResult<PersistentRecordValue> {
    // Projection rows carry their generation; every other table leaves it zero.
    let generation = u64::from(table == TableId::EdgeProjection);
    Ok(PersistentRecordValue::new(
        table,
        kind,
        1,
        generation,
        None,
        Vec::new(),
        body,
    )?)
}

fn peer_state(
    coordinator: &FederationCoordinator,
) -> TestResult<&crate::federation::coordinator::PeerState> {
    Ok(coordinator.peers.get(&PEER).ok_or("peer")?)
}

fn peer_record(phase: PeerPhase) -> FederationPeerRecord {
    FederationPeerRecord {
        server_incarnation: *INCARNATION.as_bytes(),
        recovery_epoch: [0; 16],
        phase,
        projection_generation: 3,
        next_delivery_sequence: 9,
        cursor: Some(DeliveryCursorRecord {
            delivery_sequence: 8,
            event_id: [61; 16],
        }),
        active_entry_count: 0,
        pending_generation: None,
        snapshot_required: true,
        quarantined: true,
    }
}

#[test]
fn a_peer_row_restores_its_position_and_which_incarnation_can_begin() -> TestResult {
    let another = ServerIncarnation::from_bytes([52; 16]);
    for (phase, incarnation, can_begin) in [
        (PeerPhase::Suspended, INCARNATION, true),
        (PeerPhase::Suspended, another, false),
        (PeerPhase::Expired, INCARNATION, false),
        (PeerPhase::Clean, INCARNATION, true),
        (PeerPhase::Clean, another, true),
    ] {
        let mut coordinator = owner();
        let row = value(
            TableId::FederationPeer,
            PEER_RECORD_KIND,
            peer_record(phase).encode()?,
        )?;
        let admitted = take_over(
            &mut coordinator,
            TableId::FederationPeer,
            &peer_key(PEER)?,
            &row,
        );
        assert_eq!(admitted, Ok(()));
        let state = peer_state(&coordinator)?;
        assert_eq!(state.incarnation, Some(INCARNATION));
        assert_eq!(state.phase, phase);
        assert_eq!(state.projection_generation, 3);
        assert_eq!(
            state.outbox.cursor,
            Some((8, EventId::from_bytes([61; 16])))
        );
        assert_eq!(state.outbox.reserved_next, 9);
        assert!(state.outbox.snapshot_required && state.quarantined);
        let begun = coordinator.origins.reset(PEER, incarnation);
        assert_eq!(begun.is_ok(), can_begin);
    }
    Ok(())
}

#[test]
fn a_peer_row_that_never_linked_restores_no_incarnation() -> TestResult {
    let mut coordinator = owner();
    let mut record = peer_record(PeerPhase::Clean);
    record.server_incarnation = [0; 16];
    let row = value(TableId::FederationPeer, PEER_RECORD_KIND, record.encode()?)?;
    let table = TableId::FederationPeer;
    assert_eq!(
        take_over(&mut coordinator, table, &peer_key(PEER)?, &row),
        Ok(())
    );
    let state = peer_state(&coordinator)?;
    assert_eq!(state.incarnation, None);
    // A row for a peer that is no longer configured is not this reload's to judge.
    let mut unconfigured = owner();
    assert_eq!(
        take_over(&mut unconfigured, table, &peer_key(STRANGER)?, &row),
        Ok(())
    );
    assert_eq!(
        state_of_default(&unconfigured)?,
        (None, PeerPhase::Clean, 1)
    );
    Ok(())
}

fn state_of_default(
    coordinator: &FederationCoordinator,
) -> TestResult<(Option<ServerIncarnation>, PeerPhase, u64)> {
    let state = peer_state(coordinator)?;
    Ok((state.incarnation, state.phase, state.projection_generation))
}

#[test]
fn a_peer_row_under_a_malformed_key_fails_the_reload() -> TestResult {
    let mut coordinator = owner();
    let table = TableId::FederationPeer;
    let honest = value(
        table,
        PEER_RECORD_KIND,
        peer_record(PeerPhase::Ready).encode()?,
    )?;
    let short_key = StoredKey::new(vec![50; 15])?;
    assert_eq!(
        take_over(&mut coordinator, table, &short_key, &honest),
        Err(invalid_encoding())
    );
    assert_eq!(state_of_default(&coordinator)?, (None, PeerPhase::Clean, 1));
    Ok(())
}

fn origin_object(generation: u64) -> OriginRecord {
    OriginRecord {
        network_id: NETWORK,
        home_server_id: PEER,
        server_incarnation: INCARNATION,
        origin_id: OriginId::from_bytes([70; 16]),
        generation,
        session: None,
        account: None,
    }
}

fn origin_row(
    object: &OriginRecord,
    status: OriginRowStatus,
) -> TestResult<(FederationOriginRecord, Vec<u8>)> {
    let bytes = object.to_object()?.encode_canonical()?.as_slice().to_vec();
    Ok((
        FederationOriginRecord {
            origin_object_id: *federation_object_id(&bytes).as_bytes(),
            origin_object: bytes.clone(),
            next_sequence: 6,
            status,
        },
        bytes,
    ))
}

#[test]
fn an_origin_row_restores_its_state_and_when_it_goes() -> TestResult {
    let table = TableId::FederationOrigin;
    let key = origin_key(PEER, INCARNATION, [70; 16])?;
    let origin = OriginKey {
        home_server_id: PEER,
        server_incarnation: INCARNATION,
        origin_id: OriginId::from_bytes([70; 16]),
    };
    for (stored, restored, deleted_after) in [
        (OriginRowStatus::Live, OriginStatus::Live, None),
        (OriginRowStatus::Deleted, OriginStatus::Deleted, Some(6)),
        (OriginRowStatus::Fenced, OriginStatus::Fenced, None),
    ] {
        let mut coordinator = owner();
        let (record, bytes) = origin_row(&origin_object(0), stored)?;
        let expires_at = (stored != OriginRowStatus::Live).then_some(77);
        let body = record.encode()?;
        let kind = ORIGIN_RECORD_KIND;
        let row = PersistentRecordValue::new(table, kind, 1, 0, expires_at, Vec::new(), body)?;
        assert_eq!(take_over(&mut coordinator, table, &key, &row), Ok(()));
        let entry = coordinator.origins.origin(&origin).ok_or("origin")?;
        assert_eq!(entry.status, restored);
        assert_eq!(entry.deleted_after, deleted_after);
        assert_eq!(entry.next_sequence, 6);
        let held = coordinator.held_origins.get(&origin).ok_or("held")?;
        assert_eq!(held.declaration, bytes);
        assert_eq!(held.expires_at, expires_at);
        let ended = coordinator.retention.len();
        assert_eq!(ended, usize::from(expires_at.is_some()));
    }
    Ok(())
}

type OriginDefect = fn(&mut OriginRecord);

#[test]
fn an_origin_row_whose_object_disagrees_with_its_key_fails_the_reload() -> TestResult {
    let table = TableId::FederationOrigin;
    let key = origin_key(PEER, INCARNATION, [70; 16])?;
    let defects: [OriginDefect; 4] = [
        |object| object.network_id = NetworkId::from_bytes([99; 32]),
        |object| object.home_server_id = STRANGER,
        |object| object.server_incarnation = ServerIncarnation::from_bytes([99; 16]),
        |object| object.origin_id = OriginId::from_bytes([99; 16]),
    ];
    for defect in defects {
        let mut coordinator = owner();
        let mut object = origin_object(0);
        defect(&mut object);
        let (record, _) = origin_row(&object, OriginRowStatus::Live)?;
        let row = value(table, ORIGIN_RECORD_KIND, record.encode()?)?;
        assert_eq!(
            take_over(&mut coordinator, table, &key, &row),
            Err(stale_state())
        );
        assert!(coordinator.held_origins.is_empty());
    }
    let mut coordinator = owner();
    let (mut record, _) = origin_row(&origin_object(0), OriginRowStatus::Live)?;
    record.origin_object_id = [0; 32];
    let row = value(table, ORIGIN_RECORD_KIND, record.encode()?)?;
    assert_eq!(
        take_over(&mut coordinator, table, &key, &row),
        Err(stale_state())
    );
    record.origin_object = vec![0xff; 8];
    let row = value(table, ORIGIN_RECORD_KIND, record.encode()?)?;
    assert_eq!(
        take_over(&mut coordinator, table, &key, &row),
        Err(invalid_encoding())
    );
    let short_key = StoredKey::new(vec![50; 8])?;
    assert_eq!(
        take_over(&mut coordinator, table, &short_key, &row),
        Err(invalid_encoding())
    );
    Ok(())
}

#[test]
fn a_result_row_is_retained_only_under_a_replay_key() -> TestResult {
    let mut coordinator = owner();
    let table = TableId::RequestResult;
    let body = CoordinatorResultRecord {
        request_id: [61; 16],
        request_object_id: [62; 32],
        result_object_id: [63; 32],
        result_object: vec![0xff; 8],
    }
    .encode()?;
    let row = value(table, COORDINATOR_RESULT_KIND, body)?;
    let account_service_key = StoredKey::new(vec![3; 16])?;
    assert_eq!(
        take_over(&mut coordinator, table, &account_service_key, &row),
        Ok(())
    );
    assert!(coordinator.retained.is_empty(), "another owner's row");
    let replay_key = request_result_key([4; ReplayKey::BYTES])?;
    assert_eq!(
        take_over(&mut coordinator, table, &replay_key, &row),
        Err(invalid_encoding()),
        "the retained result object must decode"
    );
    assert!(coordinator.retained.is_empty());
    Ok(())
}

fn marker(state: ProjectionGenerationState, token: Option<[u8; 32]>) -> ProjectionMarkerRecord {
    ProjectionMarkerRecord {
        state,
        state_generation: 7,
        entry_count: 0,
        entry_bytes: 0,
        digest: [8; 32],
        snapshot_token: token,
        recovery_epoch: [34; 16],
    }
}

#[test]
fn only_the_active_marker_of_the_current_generation_restores_a_ready_identity() -> TestResult {
    let table = TableId::EdgeProjection;
    let active = ProjectionGenerationState::Active;
    let pending = ProjectionGenerationState::Pending;
    for (target, generation, record, restored) in [
        (STRANGER, 1, marker(active, Some([9; 32])), false),
        (PEER, 2, marker(active, Some([9; 32])), false),
        (PEER, 1, marker(pending, Some([9; 32])), false),
        (PEER, 1, marker(active, None), false),
        (PEER, 1, marker(active, Some([9; 32])), true),
    ] {
        let mut coordinator = owner();
        let key = projection_marker_key(target, generation)?;
        let row = value(table, PROJECTION_MARKER_KIND, record.encode()?)?;
        assert_eq!(take_over(&mut coordinator, table, &key, &row), Ok(()));
        let identity = peer_state(&coordinator)?.ready_identity;
        assert_eq!(identity.is_some(), restored);
        if let Some(identity) = identity {
            assert_eq!(identity.snapshot_token.as_bytes(), &[9; 32]);
            assert_eq!(identity.projection_generation, 1);
            assert_eq!(identity.state_generation, 7);
            assert_eq!(identity.snapshot_digest.as_bytes(), &[8; 32]);
        }
    }
    Ok(())
}

fn outbox_row_for(
    target: ServerId,
    generation: u64,
    sequence: u64,
) -> TestResult<PersistentRecordValue> {
    let event = presence_event(UserId::from_bytes([62; 16]))?;
    let header = EventHeader {
        network_id: NETWORK,
        target_server_id: target,
        projection_generation: generation,
        coordinator_state_generation: 1,
        delivery_sequence: sequence,
        event_id: EventId::from_bytes([61; 16]),
        event_kind: event.kind(),
    };
    let arm = crate::federation::codec::events::event_arm_object(&event)?;
    let bytes = header.build(&arm)?.encode_canonical()?.as_slice().to_vec();
    value(
        TableId::EdgeOutbox,
        OUTBOX_EVENT_KIND,
        OutboxEventRecord {
            event_id: [61; 16],
            event_object_id: *federation_object_id(&bytes).as_bytes(),
            event_object: bytes,
        }
        .encode()?,
    )
}

fn outbox_row(sequence: u64) -> TestResult<PersistentRecordValue> {
    outbox_row_for(PEER, 1, sequence)
}

#[test]
fn an_edge_with_more_stored_events_than_the_limit_needs_a_snapshot() -> TestResult {
    let table = TableId::EdgeOutbox;
    let event = OutboxEventRecord::decode(outbox_row(0)?.body())?.event_object;
    for (objects, bytes) in [(1, 1 << 20), (512, u64::try_from(event.len())?)] {
        let mut coordinator = owner();
        coordinator.config.outbox_objects_per_edge = objects;
        coordinator.config.outbox_bytes_per_edge = bytes;
        for (sequence, kept, is_too_much) in [(0, 1, false), (1, 2, true), (2, 2, true)] {
            let row = outbox_row(sequence)?;
            let key = outbox_key(PEER, 1, sequence)?;
            assert_eq!(take_over(&mut coordinator, table, &key, &row), Ok(()));
            let outbox = &peer_state(&coordinator)?.outbox;
            assert_eq!(outbox.unacked.len(), kept);
            assert_eq!(outbox.reserved_next, sequence + 1);
            assert_eq!(outbox.snapshot_required, is_too_much);
            assert_eq!(outbox.dirty, is_too_much);
        }
    }
    Ok(())
}

#[test]
fn rows_of_events_that_nobody_gets_are_skipped() -> TestResult {
    let mut coordinator = owner();
    let table = TableId::EdgeOutbox;
    let row = outbox_row_for(STRANGER, 1, 4)?;
    let foreign = outbox_key(STRANGER, 1, 4)?;
    assert_eq!(take_over(&mut coordinator, table, &foreign, &row), Ok(()));
    let row = outbox_row_for(PEER, 2, 4)?;
    let stale = outbox_key(PEER, 2, 4)?;
    assert_eq!(take_over(&mut coordinator, table, &stale, &row), Ok(()));
    let misfiled = outbox_key(PEER, 1, 4)?;
    assert_eq!(
        take_over(&mut coordinator, table, &misfiled, &row),
        Err(stale_state()),
        "a row must agree with the key it is stored under"
    );
    let outbox = &peer_state(&coordinator)?.outbox;
    assert_eq!((outbox.unacked.len(), outbox.reserved_next), (0, 0));
    Ok(())
}

#[test]
fn a_row_that_should_be_deleted_or_leaves_a_gap_is_refused() -> TestResult {
    let mut coordinator = owner();
    let table = TableId::EdgeOutbox;
    coordinator
        .peers
        .get_mut(&PEER)
        .ok_or("peer")?
        .outbox
        .cursor = Some((4, EventId::from_bytes([61; 16])));
    for (sequence, taken) in [
        (4, Err(stale_state())),
        (6, Err(stale_state())),
        (5, Ok(())),
    ] {
        let row = outbox_row(sequence)?;
        let key = outbox_key(PEER, 1, sequence)?;
        assert_eq!(take_over(&mut coordinator, table, &key, &row), taken);
    }
    assert_eq!(peer_state(&coordinator)?.outbox.unacked.len(), 1);
    Ok(())
}
