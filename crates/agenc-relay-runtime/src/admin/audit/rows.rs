//! The stored records of the log.

use std::ops::ControlFlow;

use agenc_relay_admin::{AdminAuditCheckpoint, AdminError, AuditEvent, RelayIdentity};
use agenc_relay_storage::{PersistentRecordValue, SealedRecord, StoragePort, StoredKey, TableId};

use super::damaged;
use super::verify::TrustedKeys;
use crate::RuntimeError;
use crate::state_core::durable::{KeyDeriver, audit_checkpoint_row, audit_event_row, audit_key};
use crate::state_core::reconstruct::{RowSource, scan_table, scan_table_from};

/// The stored log with all that is needed to check it. Jobs on other threads share it.
pub(super) struct StoredLog<S = StoragePort> {
    relay: RelayIdentity,
    trusted: TrustedKeys,
    storage: S,
    keys: KeyDeriver,
}

impl<S: RowSource> StoredLog<S> {
    pub(super) const fn new(
        relay: RelayIdentity,
        trusted: TrustedKeys,
        storage: S,
        keys: KeyDeriver,
    ) -> Self {
        Self {
            relay,
            trusted,
            storage,
            keys,
        }
    }

    /// Whether signatures of this key count at this second.
    pub(super) fn trusts(&self, fingerprint: &[u8; 32], second: u64) -> bool {
        self.trusted.get(fingerprint, second).is_some()
    }

    /// Checks who signed an event.
    pub(super) fn verify_event(&self, event: &AuditEvent) -> Result<(), RuntimeError> {
        self.trusted
            .get(&event.audit_key_fingerprint(), event.created_at())
            .and_then(|key| event.verify(self.relay, key).ok())
            .ok_or_else(damaged)
    }

    /// Checks who signed a checkpoint.
    pub(super) fn verify_checkpoint(
        &self,
        checkpoint: &AdminAuditCheckpoint,
    ) -> Result<(), RuntimeError> {
        let tbs = checkpoint.tbs();
        self.trusted
            .get(&tbs.audit_key_fingerprint, tbs.created_at)
            .and_then(|key| checkpoint.verify(self.relay, key).ok())
            .ok_or_else(damaged)
    }

    /// Visits all checkpoints in order. Their signatures are not checked yet.
    pub(super) fn checkpoints(
        &self,
        mut visit: impl FnMut(AdminAuditCheckpoint) -> Result<(), RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let table = TableId::AuditCheckpoint;
        scan_table(&self.storage, table, |key, sealed| {
            visit(self.read(
                table,
                &key,
                &sealed,
                AdminAuditCheckpoint::decode_exact,
                audit_checkpoint_row,
            )?)
        })
    }

    /// Visits the events in order, from this number on, until `visit` breaks off. Their
    /// signatures are not checked yet.
    pub(super) fn events(
        &self,
        first: u64,
        page_rows: u16,
        mut visit: impl FnMut(AuditEvent) -> Result<ControlFlow<()>, RuntimeError>,
    ) -> Result<(), RuntimeError> {
        let (table, first) = (TableId::Audit, audit_key(first)?);
        scan_table_from(&self.storage, table, first, page_rows, |key, sealed| {
            visit(self.read(
                table,
                &key,
                &sealed,
                AuditEvent::decode_exact,
                audit_event_row,
            )?)
        })
    }

    /// Opens a row and reads the record in it. The row has to be the one that this record gets.
    fn read<T>(
        &self,
        table: TableId,
        key: &StoredKey,
        sealed: &[u8],
        decode: fn(&[u8]) -> Result<T, AdminError>,
        row: fn(&T) -> Result<(StoredKey, PersistentRecordValue), RuntimeError>,
    ) -> Result<T, RuntimeError> {
        let opened = self.keys.open(table, key, &SealedRecord::decode(sealed)?)?;
        let plaintext = opened.expose_for_storage_codec();
        let value = PersistentRecordValue::decode(table, plaintext)?;
        let record = decode(value.body()).map_err(|_| damaged())?;
        let (expected_key, expected) = row(&record)?;
        if expected_key != *key || expected.encode()? != plaintext {
            return Err(damaged());
        }
        Ok(record)
    }
}
