//! Transactions, each with a limit for what it may take of the disk.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::atomic::Ordering;

use redb::{AllocationAllowance, BoundedWriteTransaction, ReclaimProgress, WriteTransaction};

use super::reading::require_next_key;
use super::{
    HEADER_META_KEY, META_TABLE, RESERVATION_META_KEY, RedbStore, rejected_storage, rejected_table,
    table_definition,
};
use crate::bounded::{
    MAX_DEFERRED_RECLAIM_RECORDS, MaintenanceOutcome, map_maintenance, map_preparation_error,
    map_publication_error,
};
use crate::{
    BulkWrite, BulkWriteKind, StorageError, StorageFaultBoundary, StorageFaultSite, StoredKey,
    TableId,
};

pub(crate) enum RedbCommitFailure {
    Rejected(StorageError),
    Indeterminate,
}

pub(crate) struct RedbWrite<'a> {
    pub(crate) table: TableId,
    pub(crate) key: &'a [u8],
    pub(crate) value: Option<&'a [u8]>,
}

/// What the bulk writes of one batch did.
#[derive(Default)]
pub(crate) struct BulkChange {
    /// Bytes of the rows that were stored.
    pub(crate) stored_bytes: u64,
    /// Bytes of the rows that were replaced or deleted.
    pub(crate) removed_bytes: u64,
    /// How many rows each deletion of a range removed, in the order of the batch.
    pub(crate) range_deletions: Vec<u16>,
}

impl BulkChange {
    fn removed(&mut self, key: &[u8], sealed_record: &[u8]) {
        self.removed_bytes = self
            .removed_bytes
            .saturating_add(bulk_row_bytes(key, sealed_record));
    }
}

/// The transaction of one batch. Unless [`Self::commit`] succeeds, nothing of it takes effect.
pub(crate) struct BatchTransaction<'a> {
    store: &'a RedbStore,
    transaction: BoundedWriteTransaction,
}

impl BatchTransaction<'_> {
    /// Stores and deletes rows, which come sorted by table and key.
    pub(crate) fn write(&self, writes: &[RedbWrite<'_>]) -> Result<(), RedbCommitFailure> {
        apply_writes(&self.transaction, writes)
    }

    /// Applies bulk writes one after the other, with the rows that `seal` makes of their
    /// plaintext, and measures the rows that they store, replace and delete.
    ///
    /// Rows that are there already are not opened, so a damaged one is replaced and deleted like
    /// any other.
    pub(crate) fn write_bulk(
        &self,
        writes: &[BulkWrite],
        mut seal: impl FnMut(TableId, &StoredKey, &[u8]) -> Result<Vec<u8>, StorageError>,
    ) -> Result<BulkChange, RedbCommitFailure> {
        let mut change = BulkChange::default();
        // Every table stays open for the whole batch, for the reason that `apply_writes` gives.
        let mut tables = BTreeMap::new();
        for write in writes {
            let table = match tables.entry(write.table()) {
                Entry::Occupied(open) => open.into_mut(),
                Entry::Vacant(closed) => closed.insert(
                    self.transaction
                        .open_table(table_definition(write.table()))
                        .map_err(rejected_table)?,
                ),
            };
            match write.kind() {
                BulkWriteKind::Put { key, plaintext } => {
                    let sealed_record =
                        seal(write.table(), key, plaintext).map_err(RedbCommitFailure::Rejected)?;
                    let key = key.as_bytes();
                    let is_large = sealed_record.len() >= PAGE_FILLER.len();
                    let first = if is_large {
                        &PAGE_FILLER
                    } else {
                        sealed_record.as_slice()
                    };
                    if let Some(replaced) = table.insert(key, first).map_err(rejected_storage)? {
                        change.removed(key, replaced.value());
                    }
                    if is_large {
                        table
                            .insert(key, sealed_record.as_slice())
                            .map_err(rejected_storage)?;
                    }
                    change.stored_bytes = change
                        .stored_bytes
                        .saturating_add(bulk_row_bytes(key, &sealed_record));
                }
                BulkWriteKind::Delete { key } => {
                    let deleted = table.remove(key.as_bytes()).map_err(rejected_storage)?;
                    if let Some(deleted) = deleted {
                        change.removed(key.as_bytes(), deleted.value());
                    }
                }
                BulkWriteKind::DeleteRange { start, end, limit } => {
                    let mut deletions = 0_u16;
                    let mut previous = None;
                    let mut rows = table
                        .extract_from_if(start.as_bytes()..end.as_bytes(), |_, _| true)
                        .map_err(rejected_storage)?;
                    // Only the rows that are taken from the iterator are deleted.
                    for row in rows.by_ref().take(usize::from(*limit)) {
                        let (key, deleted) = row.map_err(rejected_storage)?;
                        require_next_key(start.as_bytes(), previous.as_deref(), key.value())
                            .map_err(RedbCommitFailure::Rejected)?;
                        change.removed(key.value(), deleted.value());
                        deletions = deletions.saturating_add(1);
                        previous = Some(key.value().to_vec());
                    }
                    rows.close().map_err(rejected_storage)?;
                    change.range_deletions.push(deletions);
                }
            }
        }
        Ok(change)
    }

    /// Stores a checkpoint and deletes all others but the previous one.
    pub(crate) fn write_checkpoint(
        &self,
        key: &[u8; 8],
        record: &[u8],
        previous_key: &[u8; 8],
    ) -> Result<(), RedbCommitFailure> {
        let mut checkpoints = self
            .transaction
            .open_table(table_definition(TableId::IntegrityCheckpoint))
            .map_err(rejected_table)?;
        checkpoints
            .insert(key.as_slice(), record)
            .map_err(rejected_storage)?;
        checkpoints
            .retain(|stored, _| stored == key.as_slice() || stored == previous_key.as_slice())
            .map_err(rejected_storage)
    }

    /// Deletes some of the manifests that the checkpoint has replaced, and returns whether more may
    /// be there. `manifest_cut` is the number of the last one that it has replaced.
    pub(crate) fn delete_replaced_manifests(
        &self,
        manifest_cut: u64,
    ) -> Result<bool, RedbCommitFailure> {
        let mut manifests = self
            .transaction
            .open_table(table_definition(TableId::IntegrityManifest))
            .map_err(rejected_table)?;
        let mut replaced = manifests
            .extract_from_if(..=manifest_cut.to_be_bytes().as_slice(), |_, _| true)
            .map_err(rejected_storage)?;
        let mut deleted = 0_usize;
        let mut bytes = 0_usize;
        let mut more = true;
        // Only the rows that are taken from the iterator are deleted.
        while more && deleted < REPLACED_MANIFESTS_DELETED && bytes < REPLACED_BYTES_DELETED {
            match replaced.next() {
                Some(row) => {
                    let (_key, record) = row.map_err(rejected_storage)?;
                    deleted += 1;
                    bytes = bytes.saturating_add(record.value().len());
                }
                None => more = false,
            }
        }
        replaced.close().map_err(rejected_storage)?;
        Ok(more)
    }

    /// Adds the control record, commits, and returns the bytes charged.
    pub(crate) fn commit(self, reservation: &[u8]) -> Result<u64, RedbCommitFailure> {
        {
            let mut meta = self
                .transaction
                .open_table(META_TABLE)
                .map_err(rejected_table)?;
            meta.insert(RESERVATION_META_KEY, reservation)
                .map_err(rejected_storage)?;
        }
        self.store.finish_transaction(self.transaction)
    }
}

/// How many of the manifests that a checkpoint has replaced one transaction deletes: this number,
/// or as many as reach these bytes. The deletion reads them, so all of them at once would hold up
/// everything else. A transaction brings one new manifest at most, so they do not pile up.
pub(crate) const REPLACED_MANIFESTS_DELETED: usize = 256;
pub(crate) const REPLACED_BYTES_DELETED: usize = 1_048_576;

/// Is stored for a moment in the place of a row that is at least as large.
///
/// redb keeps such a row in a page of its own once it is there, but it does not put it there: a
/// large row that comes between small ones stays with those before it, and the next write to one
/// of them copies it. A batch of small writes could copy more than one transaction may write.
/// After this filler has split the page, the large row that replaces it leaves the small ones
/// behind.
const PAGE_FILLER: [u8; 4_096] = [0; 4_096];

/// What a bulk row counts against the database limit: as much as a tracked row of its size, see
/// [`crate::logical_record_charge`]. There is no length that it refuses, because a stored row may
/// be damaged.
fn bulk_row_bytes(key: &[u8], sealed_record: &[u8]) -> u64 {
    let bytes = key
        .len()
        .saturating_add(sealed_record.len())
        .saturating_add(crate::ROW_OVERHEAD_BYTES);
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// Applies writes with one open table handle per run of same-table writes, each run in
/// descending key order.
///
/// Reopening a redb table for every row copies the table tree and the row's leaf path again on
/// each open, which multiplied the physical growth of a maximum-count transaction by more than
/// ten times the row bytes. Batches arrive sorted by table and key, so one handle covers a whole
/// table.
///
/// The order inside a run is load-bearing. redb 4.2.0 never rebuilds a leaf that holds a single
/// value of at least one page: an insert that lands in such a leaf becomes a new sibling leaf
/// holding that one row. With ascending keys the sibling's separator is the key just inserted, so
/// the next greater key is routed to the large leaf again, and every row of the run receives a
/// page of its own and a rewritten branch. Measured through the production workload, 65,535
/// rows of 134 bytes inserted below one 8 MiB row charged 825,901,056 bytes and grew the file by
/// 257,761,280, which no allowance of `G` can admit. With descending keys the first sibling's
/// separator bounds every later key of the run, the rows share ordinary leaves, and the same
/// transaction charges 71,286,784 bytes and grows the file by 16,625,664. Keys are distinct
/// within one batch, so the order inside the transaction changes nothing a reader can observe.
fn apply_writes(
    transaction: &WriteTransaction,
    writes: &[RedbWrite<'_>],
) -> Result<(), RedbCommitFailure> {
    for run in writes.chunk_by(|left, right| left.table == right.table) {
        let Some(first) = run.first() else {
            continue;
        };
        let mut table = transaction
            .open_table(table_definition(first.table))
            .map_err(rejected_table)?;
        for write in run.iter().rev() {
            if let Some(value) = write.value {
                table.insert(write.key, value).map_err(rejected_storage)?;
            } else {
                table.remove(write.key).map_err(rejected_storage)?;
            }
        }
    }
    Ok(())
}

impl RedbStore {
    /// Writes one control record within `allowance` and returns the bytes charged.
    pub(crate) fn write_meta(
        &self,
        key: &[u8],
        value: &[u8],
        allowance: AllocationAllowance,
    ) -> Result<u64, RedbCommitFailure> {
        let transaction = self.begin_bounded_write(allowance)?;
        {
            let mut table = transaction.open_table(META_TABLE).map_err(rejected_table)?;
            table.insert(key, value).map_err(rejected_storage)?;
        }
        self.finish_transaction(transaction)
    }

    /// Creates every table and the first control records within `allowance` and returns the
    /// bytes charged.
    pub(crate) fn initialize_database(
        &self,
        header: &[u8],
        reservation: &[u8],
        writes: &[RedbWrite<'_>],
        allowance: AllocationAllowance,
    ) -> Result<u64, RedbCommitFailure> {
        let transaction = self.begin_bounded_write(allowance)?;
        {
            let mut meta = transaction.open_table(META_TABLE).map_err(rejected_table)?;
            meta.insert(HEADER_META_KEY, header)
                .map_err(rejected_storage)?;
            meta.insert(RESERVATION_META_KEY, reservation)
                .map_err(rejected_storage)?;
        }
        for table in TableId::ALL {
            let _created = transaction
                .open_table(table_definition(table))
                .map_err(rejected_table)?;
        }
        if writes.iter().any(|write| write.value.is_none()) {
            return Err(RedbCommitFailure::Rejected(StorageError::InvalidEncoding));
        }
        apply_writes(&transaction, writes)?;
        self.finish_transaction(transaction)
    }

    /// Begins the transaction of one batch within `allowance`.
    pub(crate) fn begin_batch(
        &self,
        allowance: AllocationAllowance,
    ) -> Result<BatchTransaction<'_>, RedbCommitFailure> {
        Ok(BatchTransaction {
            store: self,
            transaction: self.begin_bounded_write(allowance)?,
        })
    }

    /// Commits rows and the control record in one transaction.
    #[cfg(test)]
    pub(crate) fn commit_records(
        &self,
        writes: &[RedbWrite<'_>],
        reservation: &[u8],
        allowance: AllocationAllowance,
    ) -> Result<u64, RedbCommitFailure> {
        let batch = self.begin_batch(allowance)?;
        batch.write(writes)?;
        batch.commit(reservation)
    }

    /// Begins one bounded write transaction charged to `allowance`.
    fn begin_bounded_write(
        &self,
        allowance: AllocationAllowance,
    ) -> Result<BoundedWriteTransaction, RedbCommitFailure> {
        self.faults
            .check(
                StorageFaultSite::TransactionBegin,
                StorageFaultBoundary::Before,
            )
            .map_err(RedbCommitFailure::Rejected)?;
        let transaction = self
            .database
            .writable()
            .map_err(RedbCommitFailure::Rejected)?
            .begin_write_bounded(allowance)
            .map_err(|_| RedbCommitFailure::Rejected(StorageError::DatabaseRejected))?;
        self.faults
            .check(
                StorageFaultSite::TransactionBegin,
                StorageFaultBoundary::After,
            )
            .map_err(RedbCommitFailure::Rejected)?;
        Ok(transaction)
    }

    /// Reclaims freed-page records of earlier transactions in one bounded publication of at
    /// most [`MAX_DEFERRED_RECLAIM_RECORDS`] records.
    ///
    /// Bounded transactions never reclaim in their own commit, so this is the deferred cleanup
    /// of the operation that owns `allowance`. Progress is durable and monotonic: a refusal
    /// reclaims nothing and leaves the database usable, and a later call resumes where the
    /// last publication stopped, including after a restart.
    pub(crate) fn reclaim_deferred(
        &self,
        allowance: AllocationAllowance,
    ) -> Result<MaintenanceOutcome<ReclaimProgress>, RedbCommitFailure> {
        let database = self
            .database
            .writable()
            .map_err(RedbCommitFailure::Rejected)?;
        map_maintenance(database.reclaim_bounded(allowance, MAX_DEFERRED_RECLAIM_RECORDS))
    }

    /// Persists the allocator state within `allowance` so that the next open needs no repair,
    /// and takes that duty from the close path whatever the outcome: after a refusal the drop
    /// only flushes and closes the file, and the next open repairs it exactly as after a crash.
    pub(crate) fn persist_for_close(
        &self,
        allowance: AllocationAllowance,
    ) -> Result<MaintenanceOutcome<()>, RedbCommitFailure> {
        let database = self
            .database
            .writable()
            .map_err(RedbCommitFailure::Rejected)?;
        map_maintenance(database.persist_allocator_state_bounded(allowance))
    }

    /// Prepares and publishes one bounded transaction and returns the bytes it charged.
    ///
    /// One flush brings the pages and the header to the disk. If the power fails before it is
    /// done, any part of them may be there. The checksums show that at the next opening, and redb
    /// takes the state before this transaction, whose pages are all still as they were.
    ///
    /// A refusal during preparation aborted the transaction cleanly: no root changed, every page
    /// it freed is allocated again, and the next writer is unaffected. Any other preparation or
    /// publication failure is uncertain and is reported as indeterminate.
    fn finish_transaction(
        &self,
        transaction: BoundedWriteTransaction,
    ) -> Result<u64, RedbCommitFailure> {
        let prepared = transaction.prepare().map_err(map_preparation_error)?;
        let charged = prepared
            .allowance_charged()
            .map_err(|_| RedbCommitFailure::Rejected(StorageError::DatabaseRejected))?;
        self.publishing.store(true, Ordering::Release);
        let published = prepared.publish();
        self.publishing.store(false, Ordering::Release);
        published.map_err(map_publication_error)?;
        Ok(charged)
    }
}
