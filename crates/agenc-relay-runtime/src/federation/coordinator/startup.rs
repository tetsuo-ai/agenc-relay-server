//! Reads the coordinator's stored rows back on the blocking start thread, before anybody can
//! connect. A row that contradicts its key, this network or another row refuses the start.

use agenc_relay_domain::DomainState;
use agenc_relay_domain::federation::{
    EdgeLink, EdgePhase, OperationKey, OriginEntry, OriginKey, OriginPrincipal, OriginStatus,
    RetainedRequest,
};
use agenc_relay_federation_wire::{
    DecodeBudget, FederationHash32, OriginRecord, ReplayKey, ResultHeader, SchemaObject,
    SnapshotIdentity, decode_projection_arm, decode_result_arm, federation_object_id,
};
use agenc_relay_storage::federation_records::{
    COORDINATOR_RESULT_KIND, CoordinatorResultRecord, FederationOriginRecord, FederationPeerRecord,
    ORIGIN_RECORD_KIND, OUTBOX_EVENT_KIND, OriginRowStatus, PEER_RECORD_KIND,
    PROJECTION_ENTRY_KIND, PROJECTION_MARKER_KIND, PeerPhase, ProjectionEntryRecord,
    ProjectionGenerationState, ProjectionMarkerRecord, parse_origin_key, parse_projection_key,
};
use agenc_relay_storage::history_records::{
    HISTORY_COORDINATOR_RESULT_KIND, HistoryCoordinatorResultRecord, HistoryResultStatus,
};
use agenc_relay_storage::{PersistentRecordValue, StoragePort, StoredKey, TableId};
use agenc_relay_types::{
    ChannelInstanceId, EventId, FederationProjectionKind, FederationResultKind, Generation,
    OriginId, RecoveryEpoch, RequestId, ServerId, ServerIncarnation, UserId,
};

use super::origin::{self, HeldOrigin, ORIGIN_DECODE_BYTES, ORIGIN_DECODE_VALUES};
use super::{FederationCoordinator, PeerState, grace, request};
use crate::RuntimeError;
use crate::federation::codec::projection::projection_record_of;
use crate::federation::codec::results::{ResultArm, result_budget};
use crate::state_core::StateCoreContext;
use crate::state_core::durable::KeyDeriver;
use crate::state_core::history::HistoryState;
use crate::state_core::projector::{EdgeDelivery, FederationProjector};
use crate::state_core::reconstruct::{invalid_encoding, scan_values, stale_state};

const ENTRY_DECODE_BYTES: usize = 16_384;
const ENTRY_DECODE_VALUES: usize = 256;

/// The tables of the federation, in the order in which their rows refer to each other.
const TABLES: [TableId; 5] = [
    TableId::FederationPeer,
    TableId::FederationOrigin,
    TableId::RequestResult,
    TableId::EdgeProjection,
    TableId::EdgeOutbox,
];

/// The parts of the state owner that the rows of the federation belong to as well.
pub(crate) struct RestoreContext<'a> {
    pub(crate) domain: &'a DomainState,
    pub(crate) projector: &'a mut FederationProjector,
    pub(crate) history: Option<&'a mut HistoryState>,
}

/// The table with a row that refused the start of a coordinator, and why.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoordinatorRestoreRefusal {
    /// The table that was read.
    pub table: TableId,
    /// What is wrong with the row, or why it could not be read.
    pub error: RuntimeError,
}

impl FederationCoordinator {
    /// Reads all rows of the federation back.
    pub(crate) fn restore(
        &mut self,
        port: &StoragePort,
        keys: &KeyDeriver,
        mut context: RestoreContext<'_>,
    ) -> Result<(), CoordinatorRestoreRefusal> {
        for table in TABLES {
            scan_values(port, keys, table, |key, value| {
                admit(self, &mut context, table, &key, &value)
            })
            .map_err(|error| CoordinatorRestoreRefusal { table, error })?;
        }
        Ok(())
    }
}

/// Every edge is away at the start. One that does not come back in time loses its sessions. One
/// that is locked out, or that the configuration does not name any more, loses them at once, and
/// the end of an edge that the last run began is completed. Rows whose time is over go now.
pub(super) fn resume(coordinator: &mut FederationCoordinator, context: &mut StateCoreContext) {
    for (peer, state) in &coordinator.peers {
        let ended = matches!(state.phase, PeerPhase::Expired | PeerPhase::Clean);
        if ended && state.incarnation.is_some() {
            context.fence_federation_peer(*peer);
        }
        super::outbox::sync_budget(coordinator, context, *peer);
    }
    for state in coordinator.peers.values_mut() {
        state.has_old_rows = true;
        let may_come_back = state.is_configured() && !state.quarantined;
        state.fence_pending = state.is_open() && !may_come_back;
    }
    grace::restored(coordinator, context);
    coordinator.sweep(context);
}

fn admit(
    coordinator: &mut FederationCoordinator,
    context: &mut RestoreContext<'_>,
    table: TableId,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    match (table, value.record_kind()) {
        (TableId::FederationPeer, PEER_RECORD_KIND) => admit_peer(coordinator, context, key, value),
        (TableId::FederationOrigin, ORIGIN_RECORD_KIND) => admit_origin(coordinator, key, value),
        (TableId::RequestResult, COORDINATOR_RESULT_KIND | HISTORY_COORDINATOR_RESULT_KIND) => {
            admit_result(coordinator, context, key, value)
        }
        (TableId::EdgeProjection, PROJECTION_ENTRY_KIND) => {
            admit_entry(coordinator, context, key, value)
        }
        (TableId::EdgeProjection, PROJECTION_MARKER_KIND) => admit_marker(coordinator, key, value),
        (TableId::EdgeOutbox, OUTBOX_EVENT_KIND) => admit_outbox(coordinator, context, key, value),
        _ => Ok(()),
    }
}

fn admit_peer(
    coordinator: &mut FederationCoordinator,
    context: &mut RestoreContext<'_>,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    let bytes = <[u8; 16]>::try_from(key.as_bytes()).map_err(|_| invalid_encoding())?;
    let peer = ServerId::from_bytes(bytes);
    let record = FederationPeerRecord::decode(value.body())?;
    let state = coordinator.peers.entry(peer);
    let state = state.or_insert_with(|| PeerState::new(None));
    restore_position(state, &record);
    if let Some(incarnation) = state.incarnation {
        // The origin table must know the incarnation before grace, expiry,
        // or a RESET under a new incarnation can fence it.
        let phase = match record.phase {
            PeerPhase::Ready | PeerPhase::Suspended => EdgePhase::Ready,
            PeerPhase::Expired => EdgePhase::Expired,
            PeerPhase::Clean => EdgePhase::Ended,
        };
        coordinator.origins.restore_edge(
            peer,
            EdgeLink {
                server_incarnation: incarnation,
                phase,
            },
        );
    }
    context.projector.set_edge(
        peer,
        EdgeDelivery {
            projection_generation: record.projection_generation,
            next_delivery_sequence: record.next_delivery_sequence,
        },
    );
    if record.snapshot_required {
        context.projector.require_snapshot(peer);
    }
    Ok(())
}

/// Takes over what the row says about the peer itself and about its deliveries.
fn restore_position(state: &mut PeerState, record: &FederationPeerRecord) {
    if record.server_incarnation != [0; 16] {
        state.incarnation = Some(ServerIncarnation::from_bytes(record.server_incarnation));
    }
    state.phase = record.phase;
    state.quarantined = record.quarantined;
    state.projection_generation = record.projection_generation;
    state.outbox.cursor = record.cursor.map(|cursor| {
        (
            cursor.delivery_sequence,
            EventId::from_bytes(cursor.event_id),
        )
    });
    state.outbox.snapshot_required = record.snapshot_required;
    state.outbox.reserved_next = record.next_delivery_sequence;
}

fn admit_origin(
    coordinator: &mut FederationCoordinator,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    let parts = parse_origin_key(key)?;
    let record = FederationOriginRecord::decode(value.body())?;
    let mut budget = DecodeBudget::new(ORIGIN_DECODE_BYTES, ORIGIN_DECODE_VALUES);
    let object = SchemaObject::decode_exact("FederationOrigin", &record.origin_object, &mut budget)
        .and_then(|object| OriginRecord::from_object(&object))
        .map_err(|_| invalid_encoding())?;
    if object.network_id != coordinator.config.network_id
        || object.home_server_id != parts.peer
        || object.server_incarnation != parts.incarnation
        || object.origin_id.as_bytes() != &parts.origin_id
        || federation_object_id(&record.origin_object).as_bytes() != &record.origin_object_id
    {
        return Err(stale_state());
    }
    let origin = OriginKey {
        home_server_id: parts.peer,
        server_incarnation: parts.incarnation,
        origin_id: OriginId::from_bytes(parts.origin_id),
    };
    let entry = restored_origin(&object, &record)?;
    coordinator.origins.restore_origin(origin, entry);
    let expires_at = value.expires_at();
    if entry.status != OriginStatus::Live {
        coordinator.retention.ended(origin, expires_at);
    }
    let held = HeldOrigin {
        declaration: record.origin_object,
        expires_at,
        ..HeldOrigin::default()
    };
    coordinator.held_origins.insert(origin, held);
    Ok(())
}

fn restored_origin(
    object: &OriginRecord,
    record: &FederationOriginRecord,
) -> Result<OriginEntry, RuntimeError> {
    let account = object
        .account
        .map(|account| {
            Generation::new(account.account_session_generation)
                .map(|generation| (account.account_id, generation))
        })
        .transpose()
        .map_err(|_| invalid_encoding())?;
    Ok(OriginEntry {
        generation: object.generation,
        next_sequence: record.next_sequence,
        deleted_after: matches!(record.status, OriginRowStatus::Deleted)
            .then_some(record.next_sequence),
        object_id: record.origin_object_id,
        principal: OriginPrincipal {
            session: object
                .session
                .map(|session| (session.session_id, session.user_id)),
            account,
        },
        status: match record.status {
            OriginRowStatus::Live => OriginStatus::Live,
            OriginRowStatus::Deleted => OriginStatus::Deleted,
            OriginRowStatus::Fenced => OriginStatus::Fenced,
        },
    })
}

/// The account service keeps its results in the same table, under shorter keys. They are not
/// the federation's to judge.
fn admit_result(
    coordinator: &mut FederationCoordinator,
    context: &mut RestoreContext<'_>,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    let Ok(bytes) = <[u8; ReplayKey::BYTES]>::try_from(key.as_bytes()) else {
        return Ok(());
    };
    let key = request::operation_key(&ReplayKey::from_bytes(bytes));
    let retained = if value.record_kind() == HISTORY_COORDINATOR_RESULT_KIND {
        history_result(coordinator, context, bytes, value)?
    } else {
        ordinary_result(coordinator, context, key, value)?
    };
    coordinator.retained.insert(key, retained);
    coordinator
        .origins
        .restore_request_id(retained.request_id, key);
    Ok(())
}

fn ordinary_result(
    coordinator: &mut FederationCoordinator,
    context: &RestoreContext<'_>,
    key: OperationKey,
    value: &PersistentRecordValue,
) -> Result<RetainedRequest, RuntimeError> {
    let record = CoordinatorResultRecord::decode(value.body())?;
    let server = key.origin.home_server_id;
    if let Some(user) = opened_session(context.domain, server, &record.result_object)? {
        origin::session_opened(coordinator, key.origin, user);
    }
    Ok(RetainedRequest {
        request_id: RequestId::from_bytes(record.request_id),
        request_object_id: record.request_object_id,
    })
}

/// The session that a request has opened, if it has not ended yet.
fn opened_session(
    domain: &DomainState,
    server: ServerId,
    result: &[u8],
) -> Result<Option<UserId>, RuntimeError> {
    let mut budget = result_budget();
    let object = SchemaObject::decode_exact("FederationResult", result, &mut budget)
        .map_err(|_| invalid_encoding())?;
    let kind = ResultHeader::from_object(&object)
        .map_err(|_| invalid_encoding())?
        .result_kind;
    if kind != FederationResultKind::SessionRegistered {
        return Ok(None);
    }
    let arm = decode_result_arm(&object, &mut budget)
        .map_err(|_| invalid_encoding())
        .and_then(|arm| ResultArm::from_object(kind, &arm).map_err(|_| invalid_encoding()))?;
    let ResultArm::SessionRegistered(registered) = arm else {
        return Err(invalid_encoding());
    };
    let is_open = domain.session(registered.user_id).is_some_and(|session| {
        session.session_id() == registered.session_id && session.home_server_id() == server
    });
    Ok(is_open.then_some(registered.user_id))
}

/// A page of the history that can be asked for again keeps the rows that it shows.
fn history_result(
    coordinator: &mut FederationCoordinator,
    context: &mut RestoreContext<'_>,
    key: [u8; ReplayKey::BYTES],
    value: &PersistentRecordValue,
) -> Result<RetainedRequest, RuntimeError> {
    let record = HistoryCoordinatorResultRecord::decode(value.body())?;
    if record.request.replay_key != key {
        return Err(stale_state());
    }
    if record.status == HistoryResultStatus::Available
        && let Some(history) = context.history.as_deref_mut()
    {
        let channel = ChannelInstanceId::from_bytes(record.page.channel_id);
        history.result_retained(channel, true)?;
        let key = request::operation_key(&ReplayKey::from_bytes(key));
        coordinator.history.available.insert(key, channel);
    }
    Ok(RetainedRequest {
        request_id: RequestId::from_bytes(record.request.request_id),
        request_object_id: record.request.request_object_id,
    })
}

fn admit_marker(
    coordinator: &mut FederationCoordinator,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    let parts = parse_projection_key(key)?;
    let record = ProjectionMarkerRecord::decode(value.body())?;
    let Some(state) = coordinator.peers.get_mut(&parts.target) else {
        return Ok(());
    };
    if parts.projection_generation != state.projection_generation
        || record.state != ProjectionGenerationState::Active
    {
        return Ok(());
    }
    let Some(token) = record.snapshot_token else {
        return Ok(());
    };
    state.ready_identity = Some(SnapshotIdentity {
        snapshot_token: FederationHash32::from_bytes(token),
        recovery_epoch: RecoveryEpoch::from_bytes(record.recovery_epoch),
        projection_generation: parts.projection_generation,
        state_generation: record.state_generation,
        snapshot_digest: FederationHash32::from_bytes(record.digest),
    });
    Ok(())
}

fn admit_entry(
    coordinator: &FederationCoordinator,
    context: &mut RestoreContext<'_>,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    let parts = parse_projection_key(key)?;
    let record = ProjectionEntryRecord::decode(value.body())?;
    let mut budget = DecodeBudget::new(ENTRY_DECODE_BYTES, ENTRY_DECODE_VALUES);
    let (arm, primary) = SchemaObject::decode_exact(
        "FederationProjectionEntry",
        &record.entry_object,
        &mut budget,
    )
    .and_then(|entry| decode_projection_arm(&entry, &mut budget))
    .map_err(|_| invalid_encoding())?;
    let kind =
        FederationProjectionKind::from_wire(primary.kind()).map_err(|_| invalid_encoding())?;
    let projection = projection_record_of(kind, &arm).map_err(|_| invalid_encoding())?;
    if coordinator
        .peers
        .get(&parts.target)
        .is_some_and(|state| state.projection_generation == parts.projection_generation)
    {
        context.projector.restore_key(parts.target, &projection);
    }
    Ok(())
}

/// An event can be younger than the row of its peer. An event whose row exists is sent again.
fn admit_outbox(
    coordinator: &mut FederationCoordinator,
    context: &mut RestoreContext<'_>,
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), RuntimeError> {
    let (parts, event) = super::outbox::decode_row(key, value)?;
    let config = &coordinator.config;
    let Some(state) = coordinator.peers.get_mut(&parts.target) else {
        return Ok(());
    };
    if parts.projection_generation != state.projection_generation {
        return Ok(());
    }
    state
        .outbox
        .restore(parts.delivery_sequence, &event, config)?;
    context.projector.set_edge(
        parts.target,
        EdgeDelivery {
            projection_generation: state.projection_generation,
            next_delivery_sequence: state.outbox.reserved_next,
        },
    );
    if state.outbox.snapshot_required {
        context.projector.require_snapshot(parts.target);
    }
    Ok(())
}

#[cfg(test)]
#[path = "startup/tests/row_admission.rs"]
mod row_admission;
