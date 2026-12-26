//! The rows in which the edge stores its copy of the state, and how far it has come with the events
//! of the coordinator.

use agenc_relay_domain::federation::{ProjectionKey, ProjectionRecord};
use agenc_relay_federation_wire::{
    CanonicalEncode as _, ProjectionEntryHeader, federation_object_id,
};
use agenc_relay_storage::federation_records::{
    DeliveryCursorRecord, FederationPeerRecord, PEER_RECORD_KIND, PROJECTION_ENTRY_KIND, PeerPhase,
    ProjectionEntryRecord, peer_key, projection_entry_key,
};
use agenc_relay_storage::{PersistentRecordValue, StoredKey, TableId};
use agenc_relay_types::EventId;

use super::sync::pending_generation;
use super::{EdgeFederation, Phase, Violation};
use crate::federation::codec::projection::{projection_arm_object, projection_kind};
use crate::state_core::durable::RecordWrite;

/// The row of an entry in the copy that the edge uses.
pub(super) fn current_entry(
    edge: &EdgeFederation,
    key: &ProjectionKey,
    revision: u64,
) -> Result<RecordWrite, Violation> {
    let record = edge.replica.record(key).ok_or(Violation::Consistency)?;
    entry(
        edge,
        &record,
        edge.replica.projection_generation(),
        revision,
    )
}

/// The row of an entry in the copy with this generation.
pub(super) fn entry(
    edge: &EdgeFederation,
    record: &ProjectionRecord,
    generation: u64,
    revision: u64,
) -> Result<RecordWrite, Violation> {
    let header = ProjectionEntryHeader {
        network_id: edge.config.network_id,
        target_server_id: edge.config.server_id,
        projection_generation: generation,
        projection_kind: projection_kind(record),
    };
    let arm = projection_arm_object(record).map_err(unwritable)?;
    let object = header.build(&arm).map_err(unwritable)?;
    let object = object.encode_canonical().map_err(unwritable)?;
    let body = ProjectionEntryRecord {
        entry_object_id: *federation_object_id(object.as_slice()).as_bytes(),
        entry_object: object.as_slice().to_vec(),
    };
    let body = body.encode().map_err(unwritable)?;
    let key = record.key();
    let key = projection_entry_key(
        edge.config.server_id,
        generation,
        key.kind(),
        &key.primary(),
    );
    let key = key.map_err(unwritable)?;
    let table = TableId::EdgeProjection;
    row(
        table,
        PROJECTION_ENTRY_KIND,
        key,
        revision,
        generation,
        body,
    )
}

/// The row that says how far the edge has come.
pub(super) fn peer(
    edge: &EdgeFederation,
    record: &FederationPeerRecord,
    revision: u64,
) -> Result<RecordWrite, Violation> {
    let key = peer_key(edge.config.coordinator.server_id()).map_err(unwritable)?;
    let body = record.encode().map_err(unwritable)?;
    row(
        TableId::FederationPeer,
        PEER_RECORD_KIND,
        key,
        revision,
        0,
        body,
    )
}

pub(super) fn row(
    table: TableId,
    kind: u16,
    key: StoredKey,
    revision: u64,
    generation: u64,
    body: Vec<u8>,
) -> Result<RecordWrite, Violation> {
    let value = PersistentRecordValue::new(table, kind, revision, generation, None, vec![], body);
    let value = value.and_then(|value| value.encode()).map_err(unwritable)?;
    RecordWrite::put(table, key, value).map_err(unwritable)
}

/// Nothing that the edge has taken in should come to this.
fn unwritable<E>(_: E) -> Violation {
    Violation::Codec
}

impl EdgeFederation {
    pub(super) fn peer_row(
        &self,
        cursor: Option<(u64, EventId)>,
        revision: u64,
    ) -> Result<RecordWrite, Violation> {
        peer(self, &self.peer_record(cursor), revision)
    }

    pub(super) fn peer_record(&self, cursor: Option<(u64, EventId)>) -> FederationPeerRecord {
        let live = self.live.as_ref().map(|live| live.coordinator);
        // Without a link the edge may still have a snapshot that waits to become active.
        let waiting = self.snapshot.as_ref().map(|snapshot| snapshot.coordinator);
        let copied = self.installed;
        let coordinator = live.or(waiting).or(copied);
        FederationPeerRecord {
            server_incarnation: coordinator
                .map_or([0; 16], |database| *database.incarnation.as_bytes()),
            recovery_epoch: coordinator
                .map_or([0; 16], |database| *database.recovery_epoch.as_bytes()),
            phase: if self.phase == Phase::Active {
                PeerPhase::Ready
            } else {
                PeerPhase::Suspended
            },
            projection_generation: self.replica.projection_generation(),
            next_delivery_sequence: cursor.map_or(0, |(sequence, _)| sequence.saturating_add(1)),
            cursor: cursor.map(|(delivery_sequence, event_id)| DeliveryCursorRecord {
                delivery_sequence,
                event_id: *event_id.as_bytes(),
            }),
            active_entry_count: u64::try_from(self.replica.entry_count()).unwrap_or(u64::MAX),
            pending_generation: pending_generation(self),
            snapshot_required: copied.is_none() || copied != coordinator,
            quarantined: false,
        }
    }
}
