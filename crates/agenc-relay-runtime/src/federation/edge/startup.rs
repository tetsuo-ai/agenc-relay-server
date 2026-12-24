//! Authenticated edge projection reconstruction before link admission.

use agenc_relay_domain::federation::ProjectionRecord;
use agenc_relay_federation_wire::{
    DecodeBudget, ProjectionEntryHeader, SchemaObject, decode_projection_arm, federation_object_id,
};
use agenc_relay_storage::federation_records::{
    FederationPeerRecord, ProjectionEntryRecord, peer_key, projection_entry_key,
};
use agenc_relay_storage::{
    PersistentRecordValue, SealedRecord, StorageError, StoragePort, StoredKey, TableId,
};
use agenc_relay_types::{EventId, RecoveryEpoch, ServerIncarnation};

use super::EdgeFederation;

#[cfg(test)]
#[path = "tests/reconstruction_pools.rs"]
mod reconstruction_pools;

use crate::RuntimeError;
use crate::state_core::durable::KeyDeriver;
use crate::state_core::reconstruct::scan_table;

/// The fixed standing-projection ceilings. These are exactly what
/// the live path admits for **one** projection generation: `snapshot_start`
/// refuses an entry count above `MAX_SNAPSHOT_ENTRIES` and `snapshot_entry`
/// refuses aggregate bytes above `MAX_SNAPSHOT_BYTES` (`sync.rs`).
///
/// An edge holds the active generation and, from the moment a snapshot
/// install begins until retention has swept the superseded rows, a pending
/// one, so both generations' entry rows are durable at once. Each generation
/// is therefore charged against its own pool: the restore must be able to
/// rebuild every state the admission side can admit, and a single shared pool
/// the size of one generation could not.
const MAX_GENERATION_BYTES: usize = 536_870_912;
const MAX_GENERATION_ROWS: usize = 1_000_000;

/// One charged reconstruction pool: the bytes and rows admitted so far.
#[derive(Default)]
struct Pool {
    bytes: usize,
    rows: usize,
}

impl Pool {
    /// Charges one row against this pool, refusing at `ceiling` with `over` as
    /// the recorded cause so the refusal does not read as stale durable state.
    fn charge(
        &mut self,
        bytes: usize,
        ceiling: (usize, usize),
        over: EdgeRestoreCause,
        cause: &mut EdgeRestoreCause,
    ) -> Result<(), RuntimeError> {
        self.bytes = self
            .bytes
            .checked_add(bytes)
            .ok_or(RuntimeError::Overflow)?;
        self.rows = self.rows.checked_add(1).ok_or(RuntimeError::Overflow)?;
        if self.bytes > ceiling.0 || self.rows > ceiling.1 {
            *cause = over;
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(())
    }
}

#[derive(Default)]
struct Restore {
    peer: Option<FederationPeerRecord>,
    projection: Vec<ProjectionRecord>,
    pending_projection: Vec<ProjectionRecord>,
    pending_marker: Option<agenc_relay_storage::federation_records::ProjectionMarkerRecord>,
    active_cut: Option<(u64, u64)>,
    active: Pool,
    pending: Pool,
}

pub(super) fn invalid() -> RuntimeError {
    RuntimeError::Storage(StorageError::StaleState)
}

/// Names the reconstruction step an edge restore was performing when it
/// refused, so one operator-visible refusal line identifies the record family
/// that could not be proved instead of naming storage in general.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeRestoreStep {
    /// The `FederationPeer` row naming this edge's coordinator.
    PeerRecord,
    /// The `EdgeProjection` entry and generation-marker rows.
    ProjectionEntries,
    /// Installing the restored projection against the peer row that counts it.
    ProjectionInstall,
    /// The `FederationOrigin` rows carrying durable connection ownership.
    OriginJournal,
    /// The `RequestResult` rows carrying the durable request journal.
    RequestJournal,
}

impl EdgeRestoreStep {
    /// Returns the fixed lowercase label this step prints in a refusal line.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PeerRecord => "federation-peer-record",
            Self::ProjectionEntries => "edge-projection-rows",
            Self::ProjectionInstall => "edge-projection-install",
            Self::OriginJournal => "federation-origin-journal",
            Self::RequestJournal => "request-result-journal",
        }
    }
}

/// Names the refusal an edge restore step would otherwise have discarded.
///
/// A step that calls into the replica gets back that owner's own
/// classification, and mapping it to a bare `StorageError::StaleState`
/// destroys the only fact an operator can act on. This carries that
/// classification out beside the step so the daemon can print it, and it
/// distinguishes a ceiling refusal from stale durable state: a ceiling refusal
/// is an admission fact about how much this edge holds, not a claim that the
/// storage layer is inconsistent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeRestoreCause {
    /// The step's own fence refused; the error carries the whole meaning.
    Unclassified,
    /// The edge replica refused the restored active standing projection.
    ActiveProjection(agenc_relay_domain::federation::ReplicaError),
    /// The edge replica refused the restored pending projection generation.
    PendingProjection(agenc_relay_domain::federation::ReplicaError),
    /// The restored active generation crosses the standing-projection ceiling.
    ActiveProjectionCeiling,
    /// The restored pending generation crosses the standing-projection ceiling.
    PendingProjectionCeiling,
}

impl core::fmt::Display for EdgeRestoreCause {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unclassified => formatter.write_str("unclassified"),
            Self::ActiveProjection(error) => write!(formatter, "active projection: {error}"),
            Self::PendingProjection(error) => write!(formatter, "pending projection: {error}"),
            Self::ActiveProjectionCeiling => {
                formatter.write_str("active projection over the standing-projection ceiling")
            }
            Self::PendingProjectionCeiling => {
                formatter.write_str("pending projection over the standing-projection ceiling")
            }
        }
    }
}

/// One refused edge restore: the step that refused, the cause it carried and
/// the error it raised.
///
/// The error keeps its own meaning; the step and the cause are the
/// identification the daemon adds when it reports the refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdgeRestoreRefusal {
    /// The reconstruction step that refused.
    pub step: EdgeRestoreStep,
    /// The classified cause the step would otherwise have discarded.
    pub cause: EdgeRestoreCause,
    /// The refusal the step raised, unchanged.
    pub error: RuntimeError,
}

impl core::fmt::Display for EdgeRestoreRefusal {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.cause {
            EdgeRestoreCause::Unclassified => {
                write!(formatter, "{}: {}", self.step.label(), self.error)
            }
            cause => write!(formatter, "{} ({cause}): {}", self.step.label(), self.error),
        }
    }
}

impl core::error::Error for EdgeRestoreRefusal {}

impl EdgeFederation {
    /// Reloads authenticated committed rows on the blocking startup thread.
    ///
    /// A refusal names the step that raised it and the cause the step would
    /// otherwise have discarded, so the daemon can report which reconstruction
    /// refused, on which record family, and whether the refusal was an
    /// admission fact or a claim about stale durable state.
    pub(crate) fn restore(
        &mut self,
        port: &StoragePort,
        keys: &KeyDeriver,
    ) -> Result<(), EdgeRestoreRefusal> {
        let mut step = EdgeRestoreStep::PeerRecord;
        let mut cause = EdgeRestoreCause::Unclassified;
        self.restore_steps(port, keys, (&mut step, &mut cause))
            .map_err(|error| EdgeRestoreRefusal { step, cause, error })
    }

    /// Runs the restore steps, recording each one in `step` before it begins
    /// and each classified refusal in `cause` before it propagates.
    fn restore_steps(
        &mut self,
        port: &StoragePort,
        keys: &KeyDeriver,
        report: (&mut EdgeRestoreStep, &mut EdgeRestoreCause),
    ) -> Result<(), RuntimeError> {
        let (step, cause) = report;
        let mut restored = Restore::default();
        *step = EdgeRestoreStep::PeerRecord;
        scan_values(port, keys, TableId::FederationPeer, |key, value| {
            if key == peer_key(self.config.coordinator.server_id())? {
                restored.peer = Some(FederationPeerRecord::decode(value.body())?);
            }
            Ok(())
        })?;
        *step = EdgeRestoreStep::ProjectionEntries;
        scan_values(port, keys, TableId::EdgeProjection, |key, value| {
            restored.projection(self, key, value, cause)
        })?;
        *step = EdgeRestoreStep::ProjectionInstall;
        restored.install_projection(self, cause)?;
        *step = EdgeRestoreStep::OriginJournal;
        scan_values(port, keys, TableId::FederationOrigin, |key, value| {
            super::journal::restore_origin(self, &key, &value)
        })?;
        *step = EdgeRestoreStep::RequestJournal;
        scan_values(port, keys, TableId::RequestResult, |key, value| {
            if value.record_kind() == agenc_relay_storage::federation_records::EDGE_REQUEST_KIND {
                super::journal::restore_request(self, &key, &value)
            } else {
                super::history::validate_restored(self, &key, &value)
            }
        })?;
        super::journal::finish_restore(self);
        Ok(())
    }
}

fn scan_values(
    port: &StoragePort,
    keys: &KeyDeriver,
    table: TableId,
    mut visit: impl FnMut(StoredKey, PersistentRecordValue) -> Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    scan_table(port, table, |key, sealed| {
        let envelope = SealedRecord::decode(&sealed)?;
        let opened = keys.open(table, &key, &envelope)?;
        let value = PersistentRecordValue::decode(table, opened.expose_for_storage_codec())?;
        visit(key, value)
    })
}

impl Restore {
    /// Charges one entry row of the active or the pending generation against
    /// that generation's own pool.
    fn charge_generation(
        &mut self,
        pending: bool,
        bytes: usize,
        cause: &mut EdgeRestoreCause,
    ) -> Result<(), RuntimeError> {
        let ceiling = (MAX_GENERATION_BYTES, MAX_GENERATION_ROWS);
        if pending {
            self.pending.charge(
                bytes,
                ceiling,
                EdgeRestoreCause::PendingProjectionCeiling,
                cause,
            )
        } else {
            self.active.charge(
                bytes,
                ceiling,
                EdgeRestoreCause::ActiveProjectionCeiling,
                cause,
            )
        }
    }

    fn marker(
        &mut self,
        edge: &EdgeFederation,
        key: &StoredKey,
        value: &PersistentRecordValue,
    ) -> Result<(), RuntimeError> {
        let parts = agenc_relay_storage::federation_records::parse_projection_key(key)?;
        let marker =
            agenc_relay_storage::federation_records::ProjectionMarkerRecord::decode(value.body())?;
        if parts.target != edge.config.server_id
            || *key
                != agenc_relay_storage::federation_records::projection_marker_key(
                    parts.target,
                    parts.projection_generation,
                )?
        {
            return Err(invalid());
        }
        if self
            .peer
            .as_ref()
            .is_some_and(|peer| peer.pending_generation == Some(parts.projection_generation))
        {
            self.pending_marker = Some(marker);
        } else if marker.state
            == agenc_relay_storage::federation_records::ProjectionGenerationState::Active
            && self
                .peer
                .as_ref()
                .is_some_and(|peer| peer.projection_generation == parts.projection_generation)
        {
            self.active_cut = Some((parts.projection_generation, marker.state_generation));
        }
        Ok(())
    }

    fn active_projection(&self, generation: u64) -> bool {
        self.peer.as_ref().is_some_and(|peer| {
            (!peer.snapshot_required || peer.pending_generation.is_some())
                && peer.projection_generation == generation
        })
    }

    fn projection(
        &mut self,
        edge: &EdgeFederation,
        key: StoredKey,
        value: PersistentRecordValue,
        cause: &mut EdgeRestoreCause,
    ) -> Result<(), RuntimeError> {
        if value.record_kind() == agenc_relay_storage::federation_records::PROJECTION_MARKER_KIND {
            return self.marker(edge, &key, &value);
        }
        let row = ProjectionEntryRecord::decode(value.body())?;
        let mut budget = DecodeBudget::new(1 << 20, 4096);
        let object =
            SchemaObject::decode_exact("FederationProjectionEntry", &row.entry_object, &mut budget)
                .map_err(|_| invalid())?;
        let header = ProjectionEntryHeader::from_object(&object).map_err(|_| invalid())?;
        if header.network_id != edge.config.network_id
            || header.target_server_id != edge.config.server_id
            || *federation_object_id(&row.entry_object).as_bytes() != row.entry_object_id
        {
            return Err(invalid());
        }
        let (arm, _) = decode_projection_arm(&object, &mut budget).map_err(|_| invalid())?;
        let record = crate::federation::codec::projection::projection_record_of(
            header.projection_kind,
            &arm,
        )
        .map_err(|_| invalid())?;
        let semantic = record.key();
        if key
            != projection_entry_key(
                edge.config.server_id,
                header.projection_generation,
                semantic.kind(),
                semantic.primary(),
            )?
        {
            return Err(invalid());
        }
        if self.active_projection(header.projection_generation) {
            self.charge_generation(false, row.entry_object.len(), cause)?;
            self.projection.push(record);
        } else if self
            .peer
            .as_ref()
            .is_some_and(|peer| peer.pending_generation == Some(header.projection_generation))
        {
            self.charge_generation(true, row.entry_object.len(), cause)?;
            self.pending_projection.push(record);
        }
        Ok(())
    }

    fn install_projection(
        &mut self,
        edge: &mut EdgeFederation,
        cause: &mut EdgeRestoreCause,
    ) -> Result<(), RuntimeError> {
        let Some(peer) = self.peer.as_ref() else {
            return Ok(());
        };
        if peer.next_delivery_sequence
            != peer
                .cursor
                .as_ref()
                .map_or(Some(0), |cursor| cursor.delivery_sequence.checked_add(1))
                .ok_or_else(invalid)?
            || (!peer.snapshot_required
                && usize::try_from(peer.active_entry_count).ok() != Some(self.projection.len()))
        {
            return Err(invalid());
        }
        let entries = std::mem::take(&mut self.projection);
        // The active generation is this edge's own rows, not a coordinator
        // snapshot: `apply` reaches states the snapshot closure refuses, and a
        // restore that cannot rebuild one of them would stop a node that
        // crossed no rule. Everything else still refuses.
        edge.replica
            .install_recovered(peer.projection_generation, entries)
            .map_err(|error| {
                *cause = EdgeRestoreCause::ActiveProjection(error);
                invalid()
            })?;
        edge.cursor = peer.cursor.as_ref().map(|cursor| {
            (
                cursor.delivery_sequence,
                EventId::from_bytes(cursor.event_id),
            )
        });
        edge.accepted_epoch = Some(RecoveryEpoch::from_bytes(peer.recovery_epoch));
        edge.installed_epoch =
            (!peer.snapshot_required).then_some(RecoveryEpoch::from_bytes(peer.recovery_epoch));
        edge.installed_incarnation = Some(ServerIncarnation::from_bytes(peer.server_incarnation));
        edge.snapshot_cut = self.active_cut;
        if let Some(generation) = peer.pending_generation {
            super::sync::restore_pending(
                edge,
                generation,
                self.pending_marker.take().ok_or_else(invalid)?,
                std::mem::take(&mut self.pending_projection),
                cause,
            )?;
        }
        Ok(())
    }
}
