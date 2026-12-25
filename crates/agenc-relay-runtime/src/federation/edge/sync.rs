//! Link synchronization on the edge: FRESUME, snapshot installation, and the
//! declaration of its connections.

use crate::state_core::durable::RecordWrite;
use agenc_relay_domain::federation::{MAX_EDGE_ENTRIES, ProjectionRecord};
use agenc_relay_federation_wire::{
    AssembledObject, DecodeBudget, DeliveryCursor, FederationFrame, FederationHash32,
    ProjectionEntryHeader, SchemaObject, SnapshotIdentity, decode_projection_arm, snapshot_digest,
};
use agenc_relay_storage::TableId;

use super::{
    CoordinatorDatabase, EdgeCompletion, EdgeFederation, PendingCommit, Phase, Violation, origin,
    outgoing, request, rows,
};
use crate::federation::MAX_COPY_BYTES;
use crate::federation::codec::projection::projection_record_of;
use crate::state_core::StateCoreContext;
use crate::state_core::fanout::FanoutRequest;

/// The fixed standing-projection ceilings.
const MAX_SNAPSHOT_ENTRIES: u64 = MAX_EDGE_ENTRIES as u64;
const MAX_SNAPSHOT_BYTES: u64 = MAX_COPY_BYTES as u64;

/// Cut rows written per checkpoint batch while installing.
const INSTALL_BATCH_ROWS: usize = 256;

/// A snapshot being received or installed.
pub(super) struct SnapshotInstall {
    identity: SnapshotIdentity,
    /// What it was taken from.
    pub(super) coordinator: CoordinatorDatabase,
    expected: u64,
    pub(super) entries: Vec<ProjectionRecord>,
    ids: Vec<FederationHash32>,
    bytes: u64,
    verified: bool,
    written: usize,
    ready_sent: bool,
    staged_end: Option<usize>,
}

/// Whether the snapshot install keeps the state owner off its safe point.
///
/// Before shutdown every install stage does, so a reload never activates
/// across a generation change. After shutdown has begun only a staged
/// install batch does: it is a local durable commit that must settle. The
/// receiving stage and the ready-sent stage wait on the coordinator alone.
pub(super) fn holds_safe_point(edge: &EdgeFederation) -> bool {
    edge.snapshot
        .as_ref()
        .is_some_and(|snapshot| !edge.stopping || snapshot.staged_end.is_some())
}

/// Abandons the install stages a stopping edge must not wait for.
///
/// | Stage | Durable state | At shutdown |
/// | --- | --- | --- |
/// | receiving (unverified) | none | abandoned |
/// | installing, batch staged | the batch | the batch settles (held by `staged_end`), the rest is abandoned in `continue_install` |
/// | installing, between batches | rows of an unmarked generation | abandoned |
/// | ready-sent | pending marker, peer `pending_generation`, every row | the wait is abandoned |
/// | switching (`SnapshotActivated` staged) | the swap | finishes; held by `commit` |
///
/// Each abandonment leaves exactly what a crash at the same point leaves.
/// Startup ignores the rows of a generation the peer record does not name,
/// and restores a marked pending generation through `restore_pending`, after
/// which `begin` sends READY again or drops it for a changed coordinator.
pub(super) fn abandon_for_shutdown(edge: &mut EdgeFederation) {
    if edge
        .snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.staged_end.is_none())
    {
        edge.snapshot = None;
    }
}

/// Resumes the stream of events on a fresh link.
pub(super) fn begin(edge: &mut EdgeFederation) {
    if let Some(snapshot) = edge
        .snapshot
        .as_ref()
        .filter(|snapshot| snapshot.ready_sent)
    {
        if is_linked_to(edge, snapshot.coordinator) {
            edge.phase = Phase::Snapshot;
            send_ready(edge);
            return;
        }
        edge.snapshot = None;
    }
    resume(edge);
}

/// Whether the live link leads to a coordinator with this database.
fn is_linked_to(edge: &EdgeFederation, database: CoordinatorDatabase) -> bool {
    let live = edge.live.as_ref();
    live.is_some_and(|live| live.coordinator == database)
}

/// Whether the replica is a copy of what the coordinator at the other end of the link has, and the
/// coordinator has not begun another snapshot since.
fn can_go_on(edge: &EdgeFederation) -> bool {
    edge.last_generation == edge.replica.projection_generation()
        && edge
            .installed
            .is_some_and(|database| is_linked_to(edge, database))
}

fn begin_origins(edge: &mut EdgeFederation) {
    edge.phase = Phase::Origins;
    edge.note_phase();
    if edge.send_frame(&FederationFrame::OriginReset {
        coordinator_server_id: edge.config.coordinator.server_id(),
        server_incarnation: edge.config.incarnation,
    }) {
        outgoing::declare_all(edge);
    }
}

/// The coordinator holds the connections of this edge and no others.
pub(super) fn origin_ready(
    edge: &mut EdgeFederation,
    incarnation: agenc_relay_types::ServerIncarnation,
) -> Result<(), Violation> {
    if incarnation != edge.config.incarnation
        || edge.phase != Phase::Origins
        || !edge.outgoing.has_ended_declarations()
    {
        return Err(Violation::Consistency);
    }
    edge.phase = Phase::Active;
    edge.note_phase();
    if let Some(live) = &edge.live {
        live.handle.mark_up();
    }
    request::resend_pending(edge);
    Ok(())
}

/// Sends FRESUME from the durable cursor, or asks for a snapshot outright
/// when the replica cannot go on. The coordinator counts on from the generation
/// that it hears. If it gave a number a second time after a restore, rows of
/// two snapshots would lie under it.
fn resume(edge: &mut EdgeFederation) {
    if matches!(edge.commit, Some(PendingCommit::OrdinaryBatch(_))) {
        return;
    }
    let cursor = match (can_go_on(edge), edge.cursor) {
        (true, Some((delivery_sequence, event_id))) => DeliveryCursor::At {
            delivery_sequence,
            event_id,
        },
        (true, None) => DeliveryCursor::Empty,
        (false, _) => DeliveryCursor::At {
            delivery_sequence: u64::MAX,
            event_id: agenc_relay_types::EventId::from_bytes([0; 16]),
        },
    };
    edge.phase = Phase::Resuming;
    edge.note_phase();
    edge.send_frame(&FederationFrame::Resume {
        coordinator_server_id: edge.config.coordinator.server_id(),
        projection_generation: edge.last_generation,
        cursor,
    });
}

/// FRESUME OK: the replica continues.
pub(super) fn resume_ok(
    edge: &mut EdgeFederation,
    projection_generation: u64,
    next_delivery_sequence: u64,
) -> Result<(), Violation> {
    if edge.phase != Phase::Resuming {
        return Err(Violation::Phase);
    }
    let expected = edge
        .cursor
        .map_or(0, |(sequence, _)| sequence.saturating_add(1));
    if !can_go_on(edge)
        || projection_generation != edge.replica.projection_generation()
        || next_delivery_sequence != expected
    {
        return Err(Violation::Consistency);
    }
    begin_origins(edge);
    Ok(())
}

/// FRESUME SNAPSHOT: BEGIN follows. The coordinator says this after READY as well, if the snapshot
/// that this edge has stored is of no use any more.
pub(super) fn resume_snapshot(edge: &mut EdgeFederation) -> Result<(), Violation> {
    if edge.phase != Phase::Resuming && !has_durable_ready(edge) {
        return Err(Violation::Phase);
    }
    edge.snapshot = None;
    edge.phase = Phase::Snapshot;
    edge.note_phase();
    Ok(())
}

/// FSNAPSHOT BEGIN: the identity is checked before anything is allocated.
pub(super) fn snapshot_begin(
    edge: &mut EdgeFederation,
    identity: SnapshotIdentity,
    entry_count: u64,
) -> Result<(), Violation> {
    if edge.phase != Phase::Snapshot || edge.snapshot.is_some() {
        return Err(Violation::Phase);
    }
    let live = edge.live.as_ref().ok_or(Violation::Phase)?;
    if identity.recovery_epoch != live.coordinator.recovery_epoch
        || identity.projection_generation <= edge.last_generation
        || entry_count > MAX_SNAPSHOT_ENTRIES
    {
        return Err(Violation::Consistency);
    }
    edge.last_generation = identity.projection_generation;
    edge.snapshot = Some(SnapshotInstall {
        identity,
        coordinator: live.coordinator,
        expected: entry_count,
        entries: Vec::new(),
        ids: Vec::new(),
        bytes: 0,
        verified: false,
        written: 0,
        ready_sent: false,
        staged_end: None,
    });
    Ok(())
}

/// FSNAPSHOT ENTRY: entries arrive in index order and are decoded at once.
pub(super) fn snapshot_entry(
    edge: &mut EdgeFederation,
    snapshot_token: FederationHash32,
    entry_index: u32,
    object_id: FederationHash32,
    object: &AssembledObject,
) -> Result<(), Violation> {
    let network_id = edge.config.network_id;
    let server_id = edge.config.server_id;
    let snapshot = edge.snapshot.as_mut().ok_or(Violation::Phase)?;
    if snapshot.identity.snapshot_token != snapshot_token
        || u64::from(entry_index) != u64::try_from(snapshot.entries.len()).unwrap_or(u64::MAX)
        || object_id != object.object_id()
        || u64::from(entry_index) >= snapshot.expected
    {
        return Err(Violation::Consistency);
    }
    let mut budget = DecodeBudget::new(1 << 20, 4_096);
    let entry =
        SchemaObject::decode_exact("FederationProjectionEntry", object.as_slice(), &mut budget)
            .map_err(|_| Violation::Codec)?;
    let header = ProjectionEntryHeader::from_object(&entry).map_err(|_| Violation::Codec)?;
    if header.network_id != network_id
        || header.target_server_id != server_id
        || header.projection_generation != snapshot.identity.projection_generation
    {
        return Err(Violation::Consistency);
    }
    let (arm, _) = decode_projection_arm(&entry, &mut budget).map_err(|_| Violation::Codec)?;
    let record =
        projection_record_of(header.projection_kind, &arm).map_err(|_| Violation::Codec)?;
    if snapshot
        .entries
        .last()
        .is_some_and(|previous| previous.key() >= record.key())
    {
        return Err(Violation::Consistency);
    }
    snapshot.bytes = snapshot
        .bytes
        .saturating_add(u64::try_from(object.len()).unwrap_or(u64::MAX));
    if snapshot.bytes > MAX_SNAPSHOT_BYTES {
        return Err(Violation::Ceiling);
    }
    snapshot.ids.push(object.object_id());
    snapshot.entries.push(record);
    Ok(())
}

/// FSNAPSHOT END: count, digest, and cross-references are verified; the
/// rows go durable before READY. A snapshot replaces what the coordinator held
/// for this edge, and with it the connections it had heard of.
pub(super) fn snapshot_end(
    edge: &mut EdgeFederation,
    snapshot_token: FederationHash32,
) -> Result<Vec<EdgeCompletion>, Violation> {
    let snapshot = edge.snapshot.as_mut().ok_or(Violation::Phase)?;
    let count = u64::try_from(snapshot.entries.len()).unwrap_or(u64::MAX);
    if snapshot.identity.snapshot_token != snapshot_token || count != snapshot.expected {
        return Err(Violation::Consistency);
    }
    let digest = snapshot_digest(
        &snapshot.identity.recovery_epoch,
        snapshot.identity.projection_generation,
        snapshot.identity.state_generation,
        &snapshot.ids,
    )
    .map_err(|_| Violation::Codec)?;
    if digest != snapshot.identity.snapshot_digest {
        return Err(Violation::Consistency);
    }
    let mut verified = agenc_relay_domain::federation::EdgeReplica::new(edge.config.server_id);
    verified
        .install(
            snapshot.identity.projection_generation,
            snapshot.entries.clone(),
        )
        .map_err(|_| Violation::Consistency)?;
    snapshot.verified = true;
    Ok(origin::end_declared(edge))
}

/// Writes the next batch of installed rows; READY follows the last one.
fn write_install_rows(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
) -> Result<(), Violation> {
    let (start, end) = match edge.snapshot.as_ref() {
        Some(snapshot) => (
            snapshot.written,
            snapshot
                .written
                .saturating_add(INSTALL_BATCH_ROWS)
                .min(snapshot.entries.len()),
        ),
        None => return Ok(()),
    };
    if let Some(snapshot) = edge.snapshot.as_mut() {
        snapshot.staged_end = Some(end);
    }
    let cursor = edge.cursor;
    let result = super::events::stage_rows(
        edge,
        context,
        cursor,
        PendingCommit::SnapshotInstalled,
        FanoutRequest::empty(),
        |edge, _, revision| install_rows(edge, start, end, revision),
    );
    if result.is_err()
        && let Some(snapshot) = edge.snapshot.as_mut()
    {
        snapshot.staged_end = None;
    }
    result
}

/// The rows of one install batch under the installed generation.
fn install_rows(
    edge: &EdgeFederation,
    start: usize,
    end: usize,
    revision: u64,
) -> Result<Vec<RecordWrite>, Violation> {
    let snapshot = edge.snapshot.as_ref().ok_or(Violation::Phase)?;
    let generation = snapshot.identity.projection_generation;
    let mut writes = Vec::new();
    for record in snapshot
        .entries
        .get(start..end)
        .ok_or(Violation::Consistency)?
    {
        writes.push(rows::entry(edge, record, generation, revision)?);
    }
    if end == snapshot.entries.len() {
        writes.push(marker_row(edge, revision, false)?);
    }
    Ok(writes)
}

/// One install batch is durable. READY follows the last one.
pub(super) fn installed(edge: &mut EdgeFederation) {
    let Some(snapshot) = edge.snapshot.as_mut() else {
        return;
    };
    if let Some(end) = snapshot.staged_end.take() {
        snapshot.written = end;
    }
    if snapshot.written < snapshot.entries.len() {
        return;
    }
    snapshot.ready_sent = true;
    edge.counters.snapshots_installed = edge.counters.snapshots_installed.saturating_add(1);
    send_ready(edge);
}

fn send_ready(edge: &mut EdgeFederation) {
    let Some(identity) = edge.snapshot.as_ref().map(|snapshot| snapshot.identity) else {
        return;
    };
    edge.send_frame(&FederationFrame::SnapshotReady {
        coordinator_server_id: edge.config.coordinator.server_id(),
        identity,
    });
}

pub(super) fn has_durable_ready(edge: &EdgeFederation) -> bool {
    edge.snapshot
        .as_ref()
        .is_some_and(|snapshot| snapshot.ready_sent)
}

pub(super) fn pending_generation(edge: &EdgeFederation) -> Option<u64> {
    edge.snapshot
        .as_ref()
        .filter(|snapshot| {
            snapshot.ready_sent || snapshot.staged_end == Some(snapshot.entries.len())
        })
        .map(|snapshot| snapshot.identity.projection_generation)
}

fn marker_row(
    edge: &EdgeFederation,
    revision: u64,
    active: bool,
) -> Result<RecordWrite, Violation> {
    use agenc_relay_storage::federation_records::{
        PROJECTION_MARKER_KIND, ProjectionGenerationState, ProjectionMarkerRecord,
        projection_marker_key,
    };
    let snapshot = edge.snapshot.as_ref().ok_or(Violation::Phase)?;
    let identity = snapshot.identity;
    let body = ProjectionMarkerRecord {
        state: if active {
            ProjectionGenerationState::Active
        } else {
            ProjectionGenerationState::Pending
        },
        state_generation: identity.state_generation,
        entry_count: snapshot.expected,
        entry_bytes: snapshot.bytes,
        digest: *identity.snapshot_digest.as_bytes(),
        snapshot_token: Some(*identity.snapshot_token.as_bytes()),
        recovery_epoch: *identity.recovery_epoch.as_bytes(),
    }
    .encode()
    .map_err(|_| Violation::Codec)?;
    let generation = identity.projection_generation;
    let key = projection_marker_key(edge.config.server_id, generation);
    let key = key.map_err(|_| Violation::Codec)?;
    let table = TableId::EdgeProjection;
    rows::row(
        table,
        PROJECTION_MARKER_KIND,
        key,
        revision,
        generation,
        body,
    )
}

/// ACTIVE authorizes a durable swap before any new-generation traffic. The
/// events of the new generation begin with number 0, so there is no cursor.
pub(super) fn snapshot_active(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    identity: SnapshotIdentity,
) -> Result<(), Violation> {
    let snapshot = edge.snapshot.as_ref().ok_or(Violation::Phase)?;
    if !snapshot.ready_sent || snapshot.identity != identity {
        return Err(Violation::Consistency);
    }
    if edge.commit.is_some() || context.is_storing() {
        return Err(Violation::Ceiling);
    }
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let mut peer = edge.peer_record(None);
    peer.projection_generation = identity.projection_generation;
    peer.active_entry_count = snapshot.expected;
    peer.pending_generation = None;
    peer.snapshot_required = false;
    let writes = vec![
        marker_row(edge, revision, true)?,
        rows::peer(edge, &peer, revision)?,
    ];
    context
        .stage_durable_with_records(plan, FanoutRequest::empty(), None, writes)
        .map_err(|_| Violation::Ceiling)?;
    edge.commit = Some(PendingCommit::SnapshotActivated);
    Ok(())
}

/// The replica continues from the snapshot.
pub(super) fn activated(edge: &mut EdgeFederation) {
    let Some(snapshot) = edge.snapshot.take() else {
        return;
    };
    let identity = snapshot.identity;
    if edge
        .replica
        .install(identity.projection_generation, snapshot.entries)
        .is_err()
    {
        return edge.fail_link(Violation::Consistency);
    }
    edge.has_old_rows = true;
    edge.cursor = None;
    edge.installed = Some(snapshot.coordinator);
    if edge.live.is_some() {
        begin_origins(edge);
    }
}

/// Takes up a stored snapshot of this coordinator that was not activated before the relay stopped.
pub(super) fn restore_pending(
    edge: &mut EdgeFederation,
    coordinator: CoordinatorDatabase,
    generation: u64,
    marker: agenc_relay_storage::federation_records::ProjectionMarkerRecord,
    entries: Vec<ProjectionRecord>,
    cause: &mut super::startup::EdgeRestoreCause,
) -> Result<(), crate::RuntimeError> {
    let invalid = super::startup::invalid;
    let token = marker.snapshot_token.ok_or_else(invalid)?;
    if marker.state != agenc_relay_storage::federation_records::ProjectionGenerationState::Pending
        || marker.recovery_epoch != *coordinator.recovery_epoch.as_bytes()
        || usize::try_from(marker.entry_count).ok() != Some(entries.len())
    {
        return Err(invalid());
    }
    verify_restored_cut(edge, generation, (&marker, &entries), cause)?;
    let mut verified = agenc_relay_domain::federation::EdgeReplica::new(edge.config.server_id);
    verified
        .install(generation, entries.clone())
        .map_err(|error| {
            *cause = super::startup::EdgeRestoreCause::PendingProjection(error);
            invalid()
        })?;
    edge.snapshot = Some(SnapshotInstall {
        identity: SnapshotIdentity {
            snapshot_token: FederationHash32::from_bytes(token),
            recovery_epoch: coordinator.recovery_epoch,
            projection_generation: generation,
            state_generation: marker.state_generation,
            snapshot_digest: FederationHash32::from_bytes(marker.digest),
        },
        coordinator,
        expected: marker.entry_count,
        written: entries.len(),
        entries,
        ids: Vec::new(),
        bytes: marker.entry_bytes,
        verified: true,
        ready_sent: true,
        staged_end: None,
    });
    Ok(())
}

/// Whether rows of a snapshot wait to be stored.
pub(super) fn is_installing(edge: &EdgeFederation) -> bool {
    edge.phase == Phase::Snapshot
        && edge
            .snapshot
            .as_ref()
            .is_some_and(|snapshot| snapshot.verified && !snapshot.ready_sent)
}

/// Stores the next rows of a snapshot when no batch is open. A relay that
/// shuts down stores no more of them: a snapshot is up to a million rows, and
/// the next start ignores an unmarked generation.
pub(super) fn continue_install(edge: &mut EdgeFederation, context: &mut StateCoreContext) {
    if !is_installing(edge) || edge.commit.is_some() || context.is_storing() {
        return;
    }
    if edge.stopping || context.is_quiescing() {
        edge.snapshot = None;
        return;
    }
    if let Err(violation) = write_install_rows(edge, context) {
        edge.fail_link(violation);
    }
}

fn verify_restored_cut(
    edge: &EdgeFederation,
    generation: u64,
    restored: (
        &agenc_relay_storage::federation_records::ProjectionMarkerRecord,
        &[ProjectionRecord],
    ),
    cause: &mut super::startup::EdgeRestoreCause,
) -> Result<(), crate::RuntimeError> {
    use agenc_relay_federation_wire::CanonicalEncode;
    let invalid = super::startup::invalid;
    let (marker, entries) = restored;
    // A generation over a standing-projection ceiling is the same admission
    // fact the live install reports as `Violation::Ceiling`; reporting it as
    // stale durable state would send an operator to the storage layer.
    let ceiling = super::startup::EdgeRestoreCause::PendingProjectionCeiling;
    if marker.entry_count > MAX_SNAPSHOT_ENTRIES {
        *cause = ceiling;
        return Err(crate::RuntimeError::LimitExceeded);
    }
    if generation <= edge.replica.projection_generation()
        || entries
            .windows(2)
            .any(|pair| matches!(pair, [first, second] if first.key() >= second.key()))
    {
        return Err(invalid());
    }
    let mut ids = Vec::new();
    let mut bytes = 0_u64;
    for record in entries {
        let arm = crate::federation::codec::projection::projection_arm_object(record)
            .map_err(|_| invalid())?;
        let encoded = ProjectionEntryHeader {
            network_id: edge.config.network_id,
            target_server_id: edge.config.server_id,
            projection_generation: generation,
            projection_kind: crate::federation::codec::projection::projection_kind(record),
        }
        .build(&arm)
        .and_then(|entry| entry.encode_canonical())
        .map_err(|_| invalid())?;
        bytes = bytes
            .checked_add(u64::try_from(encoded.as_slice().len()).map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        if bytes > MAX_SNAPSHOT_BYTES {
            *cause = ceiling;
            return Err(crate::RuntimeError::LimitExceeded);
        }
        ids.push(agenc_relay_federation_wire::federation_object_id(
            encoded.as_slice(),
        ));
    }
    let digest = snapshot_digest(
        &agenc_relay_types::RecoveryEpoch::from_bytes(marker.recovery_epoch),
        generation,
        marker.state_generation,
        &ids,
    )
    .map_err(|_| invalid())?;
    if digest.as_bytes() != &marker.digest || bytes != marker.entry_bytes {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn rejected_install(edge: &mut EdgeFederation) {
    if let Some(snapshot) = edge.snapshot.as_mut() {
        snapshot.staged_end = None;
    }
    if !has_durable_ready(edge) {
        edge.snapshot = None;
    }
}

#[cfg(test)]
#[path = "tests/sync_stages.rs"]
mod sync_stages;
