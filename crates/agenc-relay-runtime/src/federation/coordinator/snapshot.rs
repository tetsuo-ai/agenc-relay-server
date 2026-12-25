//! The snapshot for an edge whose events are gone.
//!
//! It opens a new projection generation: the cut is derived from the live
//! state at one safe point, every later event is reserved under the new
//! generation from sequence zero, and the edge receives BEGIN, the entries and
//! END as soon as the generation is stored. The cut rows are written behind
//! bounded batches. When they are complete and the edge has said READY, it
//! gets the ACTIVE line.

use agenc_relay_domain::federation::{CoordinatorProjection, MAX_EDGE_ENTRIES, ProjectionRecord};
use agenc_relay_federation_wire::{
    CanonicalEncode, FederationFrame, FederationHash32, ProjectionEntryHeader, SnapshotIdentity,
    federation_object_id, snapshot_digest,
};
use agenc_relay_storage::federation_records::{
    PROJECTION_ENTRY_KIND, PROJECTION_MARKER_KIND, ProjectionEntryRecord,
    ProjectionGenerationState, ProjectionMarkerRecord, projection_entry_key, projection_marker_key,
};
use agenc_relay_storage::{PersistentRecordValue, TableId};
use agenc_relay_types::ServerId;

use super::outbox::{self, OutboxState};
use super::{Delivery, FederationCoordinator, PendingCommit, Violation, send_object};
use crate::federation::codec::projection::{projection_arm_object, projection_kind};
use crate::federation::{LinkId, MAX_COPY_BYTES};
use crate::state_core::StateCoreContext;
use crate::state_core::durable::RecordWrite;
use crate::state_core::projector::EdgeDelivery;
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};

/// Cut rows written per checkpoint batch.
const WRITE_BATCH_ROWS: usize = 256;
/// The fixed snapshot token lifetime.
pub(super) const SNAPSHOT_TOKEN_MILLIS: u64 = 15 * 60 * 1_000;

/// One snapshot in progress or awaiting READY.
pub(super) struct Snapshot {
    pub(super) identity: SnapshotIdentity,
    pub(super) entries: Vec<Vec<u8>>,
    pub(super) records: Vec<ProjectionRecord>,
    pub(super) next_send: usize,
    pub(super) next_write: usize,
    /// Whether the edge knows of it.
    pub(super) announced: bool,
    pub(super) end_sent: bool,
    /// Whether the edge has stored it.
    pub(super) ready: bool,
    pub(super) link: LinkId,
}

impl Snapshot {
    /// Whether an entry waits until the link has room.
    pub(super) const fn awaits_room(&self) -> bool {
        self.announced && !self.end_sent
    }
}

/// The derived cut of one edge before it becomes a generation.
struct Cut {
    records: Vec<ProjectionRecord>,
    entries: Vec<Vec<u8>>,
    digest: FederationHash32,
    state_generation: u64,
}

/// Derives and bounds the cut for a new generation at the current state.
fn build_cut(
    coordinator: &FederationCoordinator,
    context: &StateCoreContext,
    peer: ServerId,
    generation: u64,
) -> Result<Cut, Violation> {
    let records = CoordinatorProjection::standing_of(context.domain(), peer);
    let state_generation = context.domain().revision().get();
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(records.len())
        .map_err(|_| Violation::Ceiling)?;
    let mut ids = Vec::new();
    ids.try_reserve_exact(records.len())
        .map_err(|_| Violation::Ceiling)?;
    let mut total_bytes = 0_u64;
    for record in &records {
        let encoded = encode_entry(coordinator.config.network_id, peer, generation, record)?;
        total_bytes = total_bytes.saturating_add(u64::try_from(encoded.len()).unwrap_or(u64::MAX));
        ids.push(federation_object_id(&encoded));
        entries.push(encoded);
    }
    if entries.len() > MAX_EDGE_ENTRIES || total_bytes > MAX_COPY_BYTES as u64 {
        return Err(Violation::Ceiling);
    }
    let digest = snapshot_digest(
        &coordinator.config.recovery_epoch,
        generation,
        state_generation,
        &ids,
    )
    .map_err(|_| Violation::Codec)?;
    Ok(Cut {
        records,
        entries,
        digest,
        state_generation,
    })
}

/// Opens a new projection generation for the edge, which has rows of generations up to `known`.
/// A coordinator that was restored may be behind its edge. It counts on from the edge's
/// generation, so that no row of the edge gets a second meaning.
pub(super) fn begin(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    known: u64,
) -> Result<(), Violation> {
    let generation = coordinator
        .peers
        .get(&peer)
        .ok_or(Violation::Misaddressed)?
        .projection_generation
        .max(known)
        .checked_add(1)
        .ok_or(Violation::Ceiling)?;
    let cut = build_cut(coordinator, context, peer, generation)?;
    let mut token = [0_u8; 32];
    context
        .entropy_mut()
        .fill_exact(&mut token)
        .map_err(|_| Violation::Ceiling)?;
    let identity = SnapshotIdentity {
        snapshot_token: FederationHash32::from_bytes(token),
        recovery_epoch: coordinator.config.recovery_epoch,
        projection_generation: generation,
        state_generation: cut.state_generation,
        snapshot_digest: cut.digest,
    };
    open_generation(coordinator, context, peer, link, identity, cut);
    let deadline = context
        .now()
        .checked_add(SNAPSHOT_TOKEN_MILLIS)
        .map_err(|_| Violation::Ceiling)?;
    context
        .timers_mut()
        .schedule(
            deadline,
            TimerKind::FederationSnapshotExpiry,
            TimedId::Peer(peer),
        )
        .map_err(|_| Violation::Ceiling)?;
    stage_marker(
        coordinator,
        context,
        peer,
        ProjectionGenerationState::Pending,
    )
}

/// A batch of the generation is stored. After the first one the edge hears of it: FRESUME SNAPSHOT
/// and FSNAPSHOT BEGIN. The entries follow with the other work. If the edge knew the generation
/// earlier, a coordinator that dies could use the number again.
pub(super) fn stored(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let state = coordinator.peers.get_mut(&peer);
    let snapshot = state.and_then(|state| state.snapshot.as_mut());
    let Some(snapshot) = snapshot.filter(|snapshot| !snapshot.announced) else {
        return;
    };
    snapshot.announced = true;
    let link = snapshot.link;
    let begin = FederationFrame::SnapshotBegin {
        edge_server_id: peer,
        identity: snapshot.identity,
        entry_count: u64::try_from(snapshot.entries.len()).unwrap_or(u64::MAX),
    };
    let answer = FederationFrame::ResumeSnapshot {
        edge_server_id: peer,
    };
    if coordinator.send_frame(context, link, peer, &answer) {
        coordinator.send_frame(context, link, peer, &begin);
    }
}

/// From this safe point every event and standing delta for the edge is
/// reserved under the new generation from sequence zero.
fn open_generation(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    link: LinkId,
    identity: SnapshotIdentity,
    cut: Cut,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    state.projection_generation = identity.projection_generation;
    state.has_old_rows = true;
    state.outbox = OutboxState::default();
    state.ready_identity = None;
    if let Some(projector) = context.federation_mut() {
        projector.set_edge(
            peer,
            EdgeDelivery {
                projection_generation: identity.projection_generation,
                next_delivery_sequence: 0,
            },
        );
        projector.install_edge(peer, &cut.records);
    }
    state.snapshot = Some(Snapshot {
        identity,
        entries: cut.entries,
        records: cut.records,
        next_send: 0,
        next_write: 0,
        announced: false,
        end_sent: false,
        ready: false,
        link,
    });
    outbox::sync_budget(coordinator, context, peer);
}

fn encode_entry(
    network_id: agenc_relay_types::NetworkId,
    peer: ServerId,
    generation: u64,
    record: &ProjectionRecord,
) -> Result<Vec<u8>, Violation> {
    let arm = projection_arm_object(record).map_err(|_| Violation::Codec)?;
    let entry = ProjectionEntryHeader {
        network_id,
        target_server_id: peer,
        projection_generation: generation,
        projection_kind: projection_kind(record),
    }
    .build(&arm)
    .map_err(|_| Violation::Codec)?;
    entry
        .encode_canonical()
        .map(|bytes| bytes.as_slice().to_vec())
        .map_err(|_| Violation::Codec)
}

/// Sends the next entries while the link has room, and END after the last.
pub(super) fn continue_send(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    let (Some(snapshot), Some(live)) = (state.snapshot.as_mut(), state.live.as_ref()) else {
        return;
    };
    if !snapshot.awaits_room() || live.link != snapshot.link {
        return;
    }
    while live.handle.has_room() {
        let Some(encoded) = snapshot.entries.get(snapshot.next_send) else {
            return send_end(coordinator, context, peer);
        };
        let Ok(entry_index) = u32::try_from(snapshot.next_send) else {
            return;
        };
        let token = snapshot.identity.snapshot_token;
        let frame = |fragment| FederationFrame::SnapshotEntry {
            edge_server_id: peer,
            snapshot_token: token,
            entry_index,
            object_id: federation_object_id(encoded),
            fragment,
        };
        let name = &coordinator.config.server_name;
        if let Err(failure) = send_object(&live.handle, name, encoded, frame) {
            let link = live.link;
            coordinator.send_failed(context, link, peer, failure);
            return;
        }
        snapshot.next_send = snapshot.next_send.saturating_add(1);
    }
}

fn send_end(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(snapshot) = coordinator
        .peers
        .get_mut(&peer)
        .and_then(|state| state.snapshot.as_mut())
    else {
        return;
    };
    snapshot.end_sent = true;
    let token = snapshot.identity.snapshot_token;
    let link = snapshot.link;
    coordinator.send_frame(
        context,
        link,
        peer,
        &FederationFrame::SnapshotEnd {
            edge_server_id: peer,
            snapshot_token: token,
        },
    );
}

/// Writes the next batch of cut rows that no later mutation replaced, and records READY after the
/// last one.
pub(super) fn continue_write(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    while coordinator.pending.is_none() {
        match write_batch(coordinator, context, peer) {
            WriteStep::Staged | WriteStep::Refused => return,
            WriteStep::Skipped => {}
            WriteStep::Done => return record_ready(coordinator, context, peer),
        }
    }
}

/// Records that the edge has stored the snapshot, now that the rows of the cut are complete: a
/// start reads back from them which entries the edge has. If the storage does not take the record,
/// the next round of the work tries again.
fn record_ready(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let state = coordinator.peers.get(&peer);
    let snapshot = state.and_then(|state| state.snapshot.as_ref());
    if snapshot.is_some_and(|snapshot| snapshot.ready) {
        let marker = ProjectionGenerationState::Active;
        let _staged = stage_marker(coordinator, context, peer, marker);
    }
}

pub(super) enum WriteStep {
    Staged,
    Refused,
    Skipped,
    Done,
}

/// Stages the next page of cut rows. A page whose staging is refused stays
/// queued at the same position: `continue_work` writes it once the
/// batch slot is free, so no row of the generation is skipped.
pub(super) fn write_batch(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) -> WriteStep {
    let Some((generation, records, start)) = coordinator.peers.get(&peer).and_then(|state| {
        state.snapshot.as_ref().map(|snapshot| {
            (
                state.projection_generation,
                &snapshot.records,
                snapshot.next_write,
            )
        })
    }) else {
        return WriteStep::Done;
    };
    if start >= records.len() {
        return WriteStep::Done;
    }
    let end = start.saturating_add(WRITE_BATCH_ROWS).min(records.len());
    let Ok(plan) = context.domain().plan_account_service_checkpoint() else {
        return WriteStep::Refused;
    };
    let revision = plan.resulting_revision().get();
    let mut writes = Vec::new();
    for record in records.get(start..end).unwrap_or(&[]) {
        writes.extend(cut_row(
            coordinator,
            context,
            peer,
            generation,
            record,
            revision,
        ));
    }
    if writes.is_empty() {
        advance_write(coordinator, peer, end);
        return WriteStep::Skipped;
    }
    let fanout = crate::state_core::fanout::FanoutRequest::empty();
    if context
        .stage_durable_with_records(plan, fanout, None, writes)
        .is_err()
    {
        return WriteStep::Refused;
    }
    advance_write(coordinator, peer, end);
    coordinator.pending = Some(PendingCommit::SnapshotRows { peer });
    WriteStep::Staged
}

fn advance_write(coordinator: &mut FederationCoordinator, peer: ServerId, end: usize) {
    if let Some(snapshot) = coordinator
        .peers
        .get_mut(&peer)
        .and_then(|state| state.snapshot.as_mut())
    {
        snapshot.next_write = end;
    }
}

/// The row for one cut record, or `None` when a later mutation already
/// wrote or removed the key under this generation.
fn cut_row(
    coordinator: &FederationCoordinator,
    context: &StateCoreContext,
    peer: ServerId,
    generation: u64,
    record: &ProjectionRecord,
    revision: u64,
) -> Option<RecordWrite> {
    let key = record.key();
    let stored = projection_entry_key(peer, generation, key.kind(), key.primary()).ok()?;
    let standing = context.federation()?.index().edge(peer)?;
    let replaced =
        !standing.holds(record) || context.index().holds(TableId::EdgeProjection, &stored);
    if replaced {
        return None;
    }
    entry_row(
        coordinator.config.network_id,
        peer,
        generation,
        record,
        revision,
        stored,
    )
    .ok()
}

fn entry_row(
    network_id: agenc_relay_types::NetworkId,
    peer: ServerId,
    generation: u64,
    record: &ProjectionRecord,
    revision: u64,
    stored: agenc_relay_storage::StoredKey,
) -> Result<RecordWrite, Violation> {
    let encoded = encode_entry(network_id, peer, generation, record)?;
    let body = ProjectionEntryRecord {
        entry_object_id: *federation_object_id(&encoded).as_bytes(),
        entry_object: encoded,
    }
    .encode()
    .map_err(|_| Violation::Codec)?;
    let plaintext = PersistentRecordValue::new(
        TableId::EdgeProjection,
        PROJECTION_ENTRY_KIND,
        revision,
        generation,
        None,
        Vec::new(),
        body,
    )
    .and_then(|value| value.encode())
    .map_err(|_| Violation::Codec)?;
    RecordWrite::put(TableId::EdgeProjection, stored, plaintext).map_err(|_| Violation::Codec)
}

/// Encodes the marker row that heads the peer's current generation.
fn marker_row(
    peer: ServerId,
    state: &super::PeerState,
    identity: SnapshotIdentity,
    marker_state: ProjectionGenerationState,
    revision: u64,
) -> Result<RecordWrite, Violation> {
    let (entry_count, entry_bytes) = state.snapshot.as_ref().map_or((0, 0), |snapshot| {
        (
            u64::try_from(snapshot.entries.len()).unwrap_or(u64::MAX),
            snapshot.entries.iter().fold(0_u64, |total, entry| {
                total.saturating_add(u64::try_from(entry.len()).unwrap_or(u64::MAX))
            }),
        )
    });
    let body = ProjectionMarkerRecord {
        state: marker_state,
        state_generation: identity.state_generation,
        entry_count,
        entry_bytes,
        digest: *identity.snapshot_digest.as_bytes(),
        snapshot_token: Some(*identity.snapshot_token.as_bytes()),
        recovery_epoch: *identity.recovery_epoch.as_bytes(),
    }
    .encode()
    .map_err(|_| Violation::Codec)?;
    let plaintext = PersistentRecordValue::new(
        TableId::EdgeProjection,
        PROJECTION_MARKER_KIND,
        revision,
        state.projection_generation,
        None,
        Vec::new(),
        body,
    )
    .and_then(|value| value.encode())
    .map_err(|_| Violation::Codec)?;
    let key =
        projection_marker_key(peer, state.projection_generation).map_err(|_| Violation::Codec)?;
    RecordWrite::put(TableId::EdgeProjection, key, plaintext).map_err(|_| Violation::Codec)
}

/// Persists the generation marker with the peer row in one batch.
fn stage_marker(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    marker_state: ProjectionGenerationState,
) -> Result<(), Violation> {
    let state = coordinator
        .peers
        .get(&peer)
        .ok_or(Violation::Misaddressed)?;
    let identity = state
        .snapshot
        .as_ref()
        .map(|snapshot| snapshot.identity)
        .ok_or(Violation::Phase)?;
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let writes = vec![
        marker_row(peer, state, identity, marker_state, revision)?,
        coordinator
            .peer_row(peer, revision)
            .map_err(|_| Violation::Codec)?,
    ];
    let fanout = crate::state_core::fanout::FanoutRequest::empty();
    context
        .stage_durable_with_records(plan, fanout, None, writes)
        .map_err(|_| Violation::Ceiling)?;
    coordinator.pending = Some(match marker_state {
        ProjectionGenerationState::Pending => PendingCommit::SnapshotRows { peer },
        _ => PendingCommit::SnapshotReady { peer },
    });
    Ok(())
}

/// Handles FSNAPSHOT READY: the edge has stored a snapshot, and ACTIVE follows
/// the durable READY record. An edge whose link has ended says READY again on
/// the next one. If its snapshot is of no use any more by then, it gets a new
/// one: the coordinator may have forgotten the snapshot together with the link,
/// or the events since then are gone.
pub(super) fn ready(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    identity: SnapshotIdentity,
) -> Result<(), Violation> {
    if coordinator.pending.is_some() {
        return Err(Violation::Ceiling);
    }
    let state = coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?;
    if let Some(snapshot) = state.snapshot.as_mut() {
        if snapshot.identity != identity || !snapshot.end_sent {
            return Err(Violation::Origin);
        }
        snapshot.ready = true;
        snapshot.link = link;
        continue_write(coordinator, context, peer);
        return Ok(());
    }
    if state.ready_identity == Some(identity) && !state.outbox.snapshot_required {
        // A re-sent READY after reconnect gets the byte-identical ACTIVE.
        let frame = FederationFrame::SnapshotActive {
            edge_server_id: peer,
            identity,
        };
        if coordinator.send_frame(context, link, peer, &frame) {
            outbox::send_from(coordinator, context, peer, 0);
        }
        return Ok(());
    }
    if !matches!(state.delivery, Delivery::Stopped) {
        return Err(Violation::Phase);
    }
    let known = identity.projection_generation;
    begin(coordinator, context, link, peer, known)
}

/// Finishes READY once its marker is durable: ACTIVE is sent and the edge
/// receives the events reserved since the cut.
pub(super) fn ready_committed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    let Some(snapshot) = state.snapshot.take() else {
        return;
    };
    let _cancelled = context
        .timers_mut()
        .cancel(TimerKind::FederationSnapshotExpiry, TimedId::Peer(peer));
    state.ready_identity = Some(snapshot.identity);
    // Projection activation preserves origin authority. A replacement RESET
    // still needs the durable Clean phase; origin replay alone advances Ready.
    let frame = FederationFrame::SnapshotActive {
        edge_server_id: peer,
        identity: snapshot.identity,
    };
    let link = snapshot.link;
    if coordinator.send_frame(context, link, peer, &frame) {
        outbox::send_from(coordinator, context, peer, 0);
    }
}

/// Drops a generation whose marker or READY row did not persist and retires
/// its link. Storage refused the batch (disk pressure, most often), and no
/// later event re-stages the marker, so the edge would otherwise sit in the
/// snapshot phase until the token expired. Reconnecting resumes from the
/// edge's committed projection once storage accepts writes again.
pub(super) fn rejected(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    let Some(snapshot) = state.snapshot.take() else {
        return;
    };
    let _cancelled = context
        .timers_mut()
        .cancel(TimerKind::FederationSnapshotExpiry, TimedId::Peer(peer));
    let link = snapshot.link;
    let live = state.live.as_ref().is_some_and(|live| live.link == link);
    if live {
        coordinator.fail_link(context, link, peer, Violation::Ceiling);
    }
}

/// Handles the expiry timer; returns whether it was one.
pub(super) fn timer_fired(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    entry: TimerEntry,
) -> bool {
    let (TimerKind::FederationSnapshotExpiry, TimedId::Peer(peer)) = (entry.kind, entry.id) else {
        return false;
    };
    expire(coordinator, context, peer);
    true
}

/// Discards a snapshot whose READY never arrived within the token lifetime.
fn expire(coordinator: &mut FederationCoordinator, context: &mut StateCoreContext, peer: ServerId) {
    let Some(state) = coordinator.peers.get_mut(&peer) else {
        return;
    };
    let Some(snapshot) = state.snapshot.as_ref() else {
        return;
    };
    if snapshot.ready {
        return;
    }
    let link = snapshot.link;
    state.snapshot = None;
    if state.live.as_ref().is_some_and(|live| live.link == link) {
        coordinator.fail_link(context, link, peer, Violation::Phase);
    }
}
