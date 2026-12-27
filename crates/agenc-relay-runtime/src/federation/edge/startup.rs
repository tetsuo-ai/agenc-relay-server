//! Reads the copy of an edge back on the blocking start thread, before there is a link or a client.

use agenc_relay_domain::federation::{MAX_EDGE_ENTRIES, ProjectionRecord};
use agenc_relay_federation_wire::{
    DecodeBudget, ProjectionEntryHeader, SchemaObject, decode_projection_arm, federation_object_id,
};
use agenc_relay_storage::federation_records::{
    FederationPeerRecord, ProjectionEntryRecord, parse_projection_key, peer_key,
    projection_entry_key,
};
use agenc_relay_storage::{PersistentRecordValue, StorageError, StoragePort, StoredKey, TableId};
use agenc_relay_types::{EventId, RecoveryEpoch, ServerIncarnation};

use super::{CoordinatorDatabase, EdgeFederation};

#[cfg(test)]
#[path = "tests/reconstruction_pools.rs"]
mod reconstruction_pools;

use crate::RuntimeError;
use crate::federation::MAX_COPY_BYTES;
use crate::state_core::durable::KeyDeriver;
use crate::state_core::reconstruct::scan_values;

/// How much of a copy has been read. It has the same limits as a snapshot.
///
/// A new copy is stored beside the one in use, so each has a count of its own. The rows of earlier
/// copies do not count. They are deleted after the start.
#[derive(Default)]
struct Pool {
    bytes: usize,
    rows: usize,
}

impl Pool {
    /// Counts one row. If it is one too many, `over` is the cause.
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
    last_generation: u64,
    projection: Vec<ProjectionRecord>,
    pending_projection: Vec<ProjectionRecord>,
    pending_marker: Option<agenc_relay_storage::federation_records::ProjectionMarkerRecord>,
    active: Pool,
    pending: Pool,
}

pub(super) fn invalid() -> RuntimeError {
    RuntimeError::Storage(StorageError::StaleState)
}

/// What the edge was reading when it could not go on. The operator is told.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeRestoreStep {
    /// The row that names the coordinator, and says how far the edge has come.
    PeerRecord,
    /// The entries of the copies, and the markers that say that a copy is complete.
    ProjectionEntries,
    /// All entries together.
    ProjectionInstall,
}

impl EdgeRestoreStep {
    /// The word for it in the message.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PeerRecord => "federation-peer-record",
            Self::ProjectionEntries => "edge-projection-rows",
            Self::ProjectionInstall => "edge-projection-install",
        }
    }
}

/// Why the edge could not go on. The error alone would only say that the state is inconsistent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgeRestoreCause {
    /// The error says all that is known.
    Unclassified,
    /// The configuration names another coordinator than the rows.
    OtherCoordinator,
    /// The entries of the copy in use do not fit together.
    ActiveProjection(agenc_relay_domain::federation::ReplicaError),
    /// The entries of the new copy do not fit together.
    PendingProjection(agenc_relay_domain::federation::ReplicaError),
    /// The copy in use is too large.
    ActiveProjectionCeiling,
    /// The new copy is too large.
    PendingProjectionCeiling,
}

impl core::fmt::Display for EdgeRestoreCause {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unclassified => formatter.write_str("unclassified"),
            Self::OtherCoordinator => {
                formatter.write_str("the database belongs to an edge of another coordinator")
            }
            Self::ActiveProjection(error) => write!(formatter, "the copy in use: {error}"),
            Self::PendingProjection(error) => write!(formatter, "the new copy: {error}"),
            Self::ActiveProjectionCeiling => {
                formatter.write_str("the copy in use is larger than a copy may be")
            }
            Self::PendingProjectionCeiling => {
                formatter.write_str("the new copy is larger than a copy may be")
            }
        }
    }
}

/// The copy of an edge that cannot be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdgeRestoreRefusal {
    /// What the edge was reading.
    pub step: EdgeRestoreStep,
    /// What is wrong with it, if more is known than the error says.
    pub cause: EdgeRestoreCause,
    /// What has failed.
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
    /// Reads what the edge has stored: its copy, a new one that waits for the coordinator, and how
    /// far it has come.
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

    /// Writes into `report` what it reads and what is wrong with it, so that both are known when a
    /// step fails.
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
            if key != peer_key(self.config.coordinator.server_id())? {
                *cause = EdgeRestoreCause::OtherCoordinator;
                return Err(invalid());
            }
            restored.peer = Some(FederationPeerRecord::decode(value.body())?);
            Ok(())
        })?;
        *step = EdgeRestoreStep::ProjectionEntries;
        scan_values(port, keys, TableId::EdgeProjection, |key, value| {
            let generation = parse_projection_key(&key)?.projection_generation;
            restored.last_generation = restored.last_generation.max(generation);
            restored.projection(self, key, value, cause)
        })?;
        self.last_generation = self.last_generation.max(restored.last_generation);
        self.has_old_rows = true;
        *step = EdgeRestoreStep::ProjectionInstall;
        restored.install_projection(self, cause)
    }
}

impl Restore {
    /// Counts an entry of the new copy or of the one in use.
    fn charge_generation(
        &mut self,
        pending: bool,
        bytes: usize,
        cause: &mut EdgeRestoreCause,
    ) -> Result<(), RuntimeError> {
        let ceiling = (MAX_COPY_BYTES, MAX_EDGE_ENTRIES);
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
        let parts = parse_projection_key(key)?;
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
        }
        Ok(())
    }

    fn active_projection(&self, generation: u64) -> bool {
        self.peer
            .as_ref()
            .is_some_and(|peer| !peer.snapshot_required && peer.projection_generation == generation)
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
        let arm = decode_projection_arm(&object, &mut budget).map_err(|_| invalid())?;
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
                &semantic.primary(),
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
        // The edge may have stopped between two events of one change.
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
        let coordinator = CoordinatorDatabase {
            incarnation: ServerIncarnation::from_bytes(peer.server_incarnation),
            recovery_epoch: RecoveryEpoch::from_bytes(peer.recovery_epoch),
        };
        edge.installed = (!peer.snapshot_required).then_some(coordinator);
        if let Some(generation) = peer.pending_generation {
            super::sync::restore_pending(
                edge,
                coordinator,
                generation,
                self.pending_marker.take().ok_or_else(invalid)?,
                std::mem::take(&mut self.pending_projection),
                cause,
            )?;
        }
        Ok(())
    }
}
