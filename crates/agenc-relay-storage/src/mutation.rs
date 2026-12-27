//! What the storage is asked for: batches of changes, and reads.

use std::collections::BTreeSet;

use agenc_relay_crypto::{MAX_STORAGE_PLAINTEXT_BYTES, StorageDigest};
use agenc_relay_types::TransactionId;
use zeroize::Zeroizing;

use crate::integrity::backup_charge;
use crate::{
    BulkWrite, BulkWriteKind, MAX_BULK_ROWS, MAX_SEALED_RECORD_BYTES, MAX_STORED_KEY_BYTES,
    MAX_TRACKED_MUTATIONS, MIN_SEALED_RECORD_BYTES, StorageError, StorageFaultSite, StoredKey,
    TableId, logical_record_charge,
};

/// Most bytes of keys and sealed records in one batch: of its tracked rows before and after,
/// and of the bulk rows that it stores. A batch that [nobody can divide](is_indivisible) may have
/// more.
const MAX_BATCH_BYTES: usize = 16_777_216;
/// Most rows that one read of a range returns.
const MAX_RANGE_READ_RECORDS: u16 = 4_096;
/// Most bytes of keys and records that one read may ask for.
pub const MAX_RANGE_READ_BYTES: usize = 16_777_216;

/// A stored record, as a change of its row has to name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExistingRecord {
    record_schema: u32,
    sealed_record_id: StorageDigest,
    sealed_record_bytes: u32,
}

impl ExistingRecord {
    /// Names a record by its schema, its ID and the length of its sealed bytes.
    pub fn new(
        record_schema: u32,
        sealed_record_id: StorageDigest,
        sealed_record_bytes: usize,
    ) -> Result<Self, StorageError> {
        if record_schema == 0
            || !(MIN_SEALED_RECORD_BYTES..=MAX_SEALED_RECORD_BYTES).contains(&sealed_record_bytes)
        {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            record_schema,
            sealed_record_id,
            sealed_record_bytes: u32::try_from(sealed_record_bytes)
                .map_err(|_| StorageError::Overflow)?,
        })
    }

    /// Returns the schema of the record, which is not 0.
    #[must_use]
    pub const fn record_schema(self) -> u32 {
        self.record_schema
    }

    /// Returns the ID of the sealed record.
    #[must_use]
    pub const fn sealed_record_id(self) -> StorageDigest {
        self.sealed_record_id
    }

    /// Returns the length of the sealed record.
    #[must_use]
    pub const fn sealed_record_bytes(self) -> u32 {
        self.sealed_record_bytes
    }
}

/// One tracked row that a batch writes or deletes.
pub struct RecordMutation {
    table: TableId,
    key: StoredKey,
    kind: RecordMutationKind,
}

enum RecordMutationKind {
    Put {
        record_schema: u32,
        before: Option<ExistingRecord>,
        plaintext: Zeroizing<Vec<u8>>,
    },
    Delete {
        before: ExistingRecord,
    },
}

impl RecordMutation {
    /// Writes a row. `before` is the record that is replaced, if there is one.
    pub fn put(
        table: TableId,
        key: StoredKey,
        record_schema: u32,
        before: Option<ExistingRecord>,
        plaintext: Vec<u8>,
    ) -> Result<Self, StorageError> {
        if record_schema == 0 || plaintext.len() > MAX_STORAGE_PLAINTEXT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        if before.is_some_and(|record| record.record_schema != record_schema) {
            return Err(StorageError::UnsupportedVersion);
        }
        Ok(Self {
            table,
            key,
            kind: RecordMutationKind::Put {
                record_schema,
                before,
                plaintext: Zeroizing::new(plaintext),
            },
        })
    }

    /// Deletes a row, which has to hold the record `before`.
    #[must_use]
    pub fn delete(table: TableId, key: StoredKey, before: ExistingRecord) -> Self {
        Self {
            table,
            key,
            kind: RecordMutationKind::Delete { before },
        }
    }

    /// Returns the table of the row.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    /// Returns the key of the row.
    #[must_use]
    pub const fn key(&self) -> &StoredKey {
        &self.key
    }

    pub(crate) const fn before(&self) -> Option<ExistingRecord> {
        match &self.kind {
            RecordMutationKind::Put { before, .. } => *before,
            RecordMutationKind::Delete { before } => Some(*before),
        }
    }

    pub(crate) fn resulting_sealed_bytes(&self) -> Result<Option<usize>, StorageError> {
        match &self.kind {
            RecordMutationKind::Put { plaintext, .. } => plaintext
                .len()
                .checked_add(MIN_SEALED_RECORD_BYTES)
                .map(Some)
                .ok_or(StorageError::Overflow),
            RecordMutationKind::Delete { .. } => Ok(None),
        }
    }

    pub(crate) fn plaintext(&self) -> Option<&[u8]> {
        match &self.kind {
            RecordMutationKind::Put { plaintext, .. } => Some(plaintext),
            RecordMutationKind::Delete { .. } => None,
        }
    }

    /// Returns the schema of the record that is written or deleted.
    #[must_use]
    pub const fn record_schema(&self) -> u32 {
        match &self.kind {
            RecordMutationKind::Put { record_schema, .. } => *record_schema,
            RecordMutationKind::Delete { before } => before.record_schema,
        }
    }

    /// Returns whether the row is deleted.
    #[must_use]
    pub const fn is_deletion(&self) -> bool {
        matches!(self.kind, RecordMutationKind::Delete { .. })
    }
}

/// What the database holds before a batch, and what the configuration allows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageAccountingLimits {
    /// Bytes of all records.
    pub current_logical_database_bytes: u64,
    /// Bytes of all bulk rows.
    pub current_bulk_database_bytes: u64,
    /// Length of a backup.
    pub current_backup_stream_bytes: u64,
    /// Most bytes of records and bulk rows together.
    pub database_max_bytes: u64,
    /// Greatest length of a backup.
    pub backup_max_bytes: u64,
}

/// The bytes of rows in the database and in a backup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct StoredBytes {
    pub(crate) database: u64,
    pub(crate) backup: u64,
}

impl StoredBytes {
    /// Bulk rows. A backup does not hold them.
    pub(crate) const fn of_bulk_rows(bytes: u64) -> Self {
        Self {
            database: bytes,
            backup: 0,
        }
    }

    pub(crate) fn of_row(key_len: usize, sealed_bytes: usize) -> Result<Self, StorageError> {
        let database = logical_record_charge(key_len, sealed_bytes)?;
        Ok(Self {
            database,
            backup: backup_charge(database)?,
        })
    }

    pub(crate) fn plus(self, other: Self) -> Result<Self, StorageError> {
        let sum = |one: u64, other: u64| one.checked_add(other).ok_or(StorageError::Overflow);
        Ok(Self {
            database: sum(self.database, other.database)?,
            backup: sum(self.backup, other.backup)?,
        })
    }

    pub(crate) fn minus(self, other: Self) -> Result<Self, StorageError> {
        let rest = |one: u64, other: u64| one.checked_sub(other).ok_or(StorageError::StaleState);
        Ok(Self {
            database: rest(self.database, other.database)?,
            backup: rest(self.backup, other.backup)?,
        })
    }
}

/// What the rows come to after a batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ResultingBytes {
    /// All rows.
    pub(crate) all: StoredBytes,
    /// The same as if the batch had not touched the rows that are not [limited](is_limited).
    pub(crate) limited: StoredBytes,
}

impl ResultingBytes {
    fn add(&mut self, row: StoredBytes, is_limited: bool) -> Result<(), StorageError> {
        self.all = self.all.plus(row)?;
        if is_limited {
            self.limited = self.limited.plus(row)?;
        }
        Ok(())
    }

    fn remove(&mut self, row: StoredBytes, is_limited: bool) -> Result<(), StorageError> {
        self.all = self.all.minus(row)?;
        if is_limited {
            self.limited = self.limited.minus(row)?;
        }
        Ok(())
    }
}

impl StorageAccountingLimits {
    /// What all records come to.
    pub(crate) const fn records(&self) -> StoredBytes {
        StoredBytes {
            database: self.current_logical_database_bytes,
            backup: self.current_backup_stream_bytes,
        }
    }

    /// Refuses a batch after which there is more than the limits allow, if it makes the limited
    /// rows larger. Any other batch is right even then: otherwise nothing could be deleted once
    /// there is too much, which also happens when a start lowers a limit.
    ///
    /// `bulk` is what the bulk rows come to after the batch.
    pub(crate) fn require_room(
        &self,
        after: ResultingBytes,
        bulk: StoredBytes,
    ) -> Result<(), StorageError> {
        let bulk_before = StoredBytes::of_bulk_rows(self.current_bulk_database_bytes);
        let before = self.records().plus(bulk_before)?;
        let (all, limited) = (after.all.plus(bulk)?, after.limited.plus(bulk)?);
        let has_room = (all.database <= self.database_max_bytes
            || limited.database <= before.database)
            && (all.backup <= self.backup_max_bytes || limited.backup <= before.backup);
        if has_room {
            Ok(())
        } else {
            Err(StorageError::LimitExceeded)
        }
    }
}

/// Names a batch, the state of the database on which it builds, and whether it changes that state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageMutationHead {
    /// The ID of the batch.
    pub transaction_id: TransactionId,
    /// The storage commit sequence before the batch.
    pub expected_storage_commit_sequence: u64,
    /// The state generation before the batch.
    pub expected_state_generation: u64,
    /// Whether the batch raises the state generation by one.
    pub advances_state: bool,
}

/// What one transaction of the storage changes.
///
/// It holds mutations of tracked rows, writes to bulk tables, or both. A batch of bulk writes
/// alone leaves the state generation, the manifests and the length of a backup as they are.
pub struct StorageMutationBatch {
    transaction_id: TransactionId,
    expected_storage_commit_sequence: u64,
    expected_state_generation: u64,
    resulting_state_generation: u64,
    seal_count: u32,
    expected: StoredBytes,
    expected_bulk_database_bytes: u64,
    resulting: ResultingBytes,
    mutations: Vec<RecordMutation>,
    bulk_writes: Vec<BulkWrite>,
    fault_site: Option<StorageFaultSite>,
}

impl StorageMutationBatch {
    /// Puts the mutations in order, counts their bytes and checks them against the limits.
    ///
    /// How much a bulk write adds or frees depends on the rows that are there. The storage
    /// therefore checks the limit of the database again for a batch with bulk writes, and refuses
    /// it with `LimitExceeded` if there would be too much.
    pub fn new(
        head: StorageMutationHead,
        accounting: StorageAccountingLimits,
        mutations: Vec<RecordMutation>,
        bulk_writes: Vec<BulkWrite>,
    ) -> Result<Self, StorageError> {
        Self::new_for_scope(
            head,
            accounting,
            mutations,
            bulk_writes,
            MutationScope::Live,
        )
    }

    /// Puts mutations in order and checks them as [`Self::new`] does, for a caller that wants to
    /// know whether they fit before it makes a batch of them.
    pub fn preflight_contents(
        accounting: StorageAccountingLimits,
        mutations: &mut [RecordMutation],
        bulk_writes: &[BulkWrite],
    ) -> Result<(), StorageError> {
        mutation_content(accounting, mutations, bulk_writes, MutationScope::Live).map(|_| ())
    }

    /// Builds a batch of a restore, the only one that may change its marker.
    pub(crate) fn new_restored(
        head: StorageMutationHead,
        accounting: StorageAccountingLimits,
        mutations: Vec<RecordMutation>,
    ) -> Result<Self, StorageError> {
        Self::new_for_scope(
            head,
            accounting,
            mutations,
            Vec::new(),
            MutationScope::Restore,
        )
    }

    fn new_for_scope(
        head: StorageMutationHead,
        accounting: StorageAccountingLimits,
        mut mutations: Vec<RecordMutation>,
        bulk_writes: Vec<BulkWrite>,
        scope: MutationScope,
    ) -> Result<Self, StorageError> {
        // The manifest of the tracked rows is what records a new state generation.
        if head.advances_state && mutations.is_empty() {
            return Err(StorageError::InvalidEncoding);
        }
        let resulting_state_generation = head
            .expected_state_generation
            .checked_add(u64::from(head.advances_state))
            .ok_or(StorageError::Overflow)?;
        let content = mutation_content(accounting, &mut mutations, &bulk_writes, scope)?;
        Ok(Self {
            transaction_id: head.transaction_id,
            expected_storage_commit_sequence: head.expected_storage_commit_sequence,
            expected_state_generation: head.expected_state_generation,
            resulting_state_generation,
            seal_count: content.seal_count,
            expected: accounting.records(),
            expected_bulk_database_bytes: accounting.current_bulk_database_bytes,
            resulting: content.resulting,
            mutations,
            bulk_writes,
            fault_site: None,
        })
    }

    /// Returns the ID of the batch.
    #[must_use]
    pub const fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    pub(crate) const fn expected_storage_commit_sequence(&self) -> u64 {
        self.expected_storage_commit_sequence
    }

    /// Returns the state generation before the batch.
    #[must_use]
    pub const fn expected_state_generation(&self) -> u64 {
        self.expected_state_generation
    }

    /// Returns the state generation after the batch.
    #[must_use]
    pub const fn resulting_state_generation(&self) -> u64 {
        self.resulting_state_generation
    }

    /// Returns how many records the batch seals, and so how many nonces it needs.
    #[must_use]
    pub const fn seal_count(&self) -> u32 {
        self.seal_count
    }

    /// What all records come to before the batch.
    pub(crate) const fn expected(&self) -> StoredBytes {
        self.expected
    }

    pub(crate) const fn expected_bulk_database_bytes(&self) -> u64 {
        self.expected_bulk_database_bytes
    }

    /// Returns the bytes of all records after the batch.
    #[must_use]
    pub const fn resulting_logical_database_bytes(&self) -> u64 {
        self.resulting.all.database
    }

    /// Returns the length of a backup after the batch.
    #[must_use]
    pub const fn resulting_backup_stream_bytes(&self) -> u64 {
        self.resulting.all.backup
    }

    /// What the tracked rows come to after the batch.
    pub(crate) const fn resulting(&self) -> ResultingBytes {
        self.resulting
    }

    /// Returns the mutations in the order of table and key.
    #[must_use]
    pub fn mutations(&self) -> &[RecordMutation] {
        &self.mutations
    }

    /// Returns the bulk writes in the order in which they take effect.
    #[must_use]
    pub fn bulk_writes(&self) -> &[BulkWrite] {
        &self.bulk_writes
    }

    pub(crate) fn with_fault_site(mut self, fault_site: StorageFaultSite) -> Self {
        self.fault_site = Some(fault_site);
        self
    }

    pub(crate) const fn fault_site(&self) -> Option<StorageFaultSite> {
        self.fault_site
    }
}

struct MutationContent {
    resulting: ResultingBytes,
    seal_count: u32,
}

struct ContentAccounting {
    resulting: ResultingBytes,
    puts: usize,
    bytes: usize,
    bulk_rows: usize,
}

fn mutation_content(
    accounting: StorageAccountingLimits,
    mutations: &mut [RecordMutation],
    bulk_writes: &[BulkWrite],
    scope: MutationScope,
) -> Result<MutationContent, StorageError> {
    if mutations.is_empty() && bulk_writes.is_empty() {
        return Err(StorageError::InvalidEncoding);
    }
    if mutations.len() > MAX_TRACKED_MUTATIONS {
        return Err(StorageError::LimitExceeded);
    }
    mutations.sort_by(|left, right| {
        (left.table(), left.key().as_bytes()).cmp(&(right.table(), right.key().as_bytes()))
    });
    let mut previous = None;
    let before = accounting.records();
    let mut totals = ContentAccounting {
        resulting: ResultingBytes {
            all: before,
            limited: before,
        },
        puts: 0,
        bytes: 0,
        bulk_rows: 0,
    };
    for mutation in mutations.iter() {
        let identity = (mutation.table(), mutation.key().as_bytes());
        if !mutation.table().is_integrity_tracked()
            || (scope, mutation.table()) == (MutationScope::Live, TableId::StorageConstruction)
            || previous == Some(identity)
        {
            return Err(StorageError::InvalidEncoding);
        }
        previous = Some(identity);
        totals.add(mutation, is_limited(mutation.table(), scope))?;
    }
    for write in bulk_writes {
        totals.add_bulk(write)?;
    }
    totals.finish(accounting, mutations, bulk_writes)
}

impl ContentAccounting {
    fn add(&mut self, mutation: &RecordMutation, is_limited: bool) -> Result<(), StorageError> {
        let key_len = mutation.key().as_bytes().len();
        if let Some(before) = mutation.before() {
            let before_bytes =
                usize::try_from(before.sealed_record_bytes).map_err(|_| StorageError::Overflow)?;
            self.bytes = self
                .bytes
                .checked_add(before_bytes)
                .ok_or(StorageError::Overflow)?;
            let row = StoredBytes::of_row(key_len, before_bytes)?;
            self.resulting.remove(row, is_limited)?;
        }
        if let Some(after_bytes) = mutation.resulting_sealed_bytes()? {
            self.bytes = self
                .bytes
                .checked_add(after_bytes)
                .ok_or(StorageError::Overflow)?;
            self.puts = self.puts.checked_add(1).ok_or(StorageError::Overflow)?;
            let row = StoredBytes::of_row(key_len, after_bytes)?;
            self.resulting.add(row, is_limited)?;
        }
        self.bytes = self
            .bytes
            .checked_add(key_len)
            .ok_or(StorageError::Overflow)?;
        Ok(())
    }

    fn add_bulk(&mut self, write: &BulkWrite) -> Result<(), StorageError> {
        let (rows, stored_bytes) = match write.kind() {
            BulkWriteKind::Put { key, plaintext } => {
                self.puts = self.puts.checked_add(1).ok_or(StorageError::Overflow)?;
                let sealed_bytes = plaintext.len().checked_add(MIN_SEALED_RECORD_BYTES);
                (
                    1,
                    sealed_bytes.and_then(|bytes| bytes.checked_add(key.as_bytes().len())),
                )
            }
            BulkWriteKind::Delete { .. } => (1, Some(0)),
            BulkWriteKind::DeleteRange { limit, .. } => (usize::from(*limit), Some(0)),
        };
        self.bulk_rows = self
            .bulk_rows
            .checked_add(rows)
            .ok_or(StorageError::Overflow)?;
        self.bytes = stored_bytes
            .and_then(|bytes| self.bytes.checked_add(bytes))
            .ok_or(StorageError::Overflow)?;
        Ok(())
    }

    fn finish(
        mut self,
        accounting: StorageAccountingLimits,
        mutations: &[RecordMutation],
        bulk_writes: &[BulkWrite],
    ) -> Result<MutationContent, StorageError> {
        // One seal for StateMeta, and one for the manifest if there are tracked rows.
        let mut seals = self.puts.checked_add(1).ok_or(StorageError::Overflow)?;
        if !mutations.is_empty() {
            let manifest_bytes = manifest_plaintext_bytes(mutations) + MIN_SEALED_RECORD_BYTES;
            self.resulting
                .add(StoredBytes::of_row(8, manifest_bytes)?, false)?;
            seals = seals.checked_add(1).ok_or(StorageError::Overflow)?;
        }
        let is_too_large = self.bytes > MAX_BATCH_BYTES && !is_indivisible(mutations);
        if is_too_large || self.bulk_rows > MAX_BULK_ROWS {
            return Err(StorageError::LimitExceeded);
        }
        // Bulk writes may free as much as there is; the storage owner checks what is left.
        let bulk_database_bytes = if bulk_writes.is_empty() {
            accounting.current_bulk_database_bytes
        } else {
            0
        };
        let bulk = StoredBytes::of_bulk_rows(bulk_database_bytes);
        accounting.require_room(self.resulting, bulk)?;
        Ok(MutationContent {
            resulting: self.resulting,
            seal_count: u32::try_from(seals).map_err(|_| StorageError::Overflow)?,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum MutationScope {
    Live,
    Restore,
}

/// Whether the limits can refuse a row of this table.
///
/// They stop what people store. What the relay writes down about its own work goes on, because
/// without it nothing can end or be deleted: the manifest of a batch, the audit log, and what
/// belongs to the links of a federation. The relay deletes these rows by itself. A restore may add
/// everything that its backup holds.
const fn is_limited(table: TableId, scope: MutationScope) -> bool {
    matches!(scope, MutationScope::Live)
        && !matches!(
            table,
            TableId::Audit
                | TableId::AuditCheckpoint
                | TableId::FederationPeer
                | TableId::FederationOrigin
                | TableId::RequestResult
                | TableId::EdgeOutbox
                | TableId::EdgeProjection
        )
}

/// Whether smaller batches cannot do the same: these rows end one session, or they change an
/// account, which can end all its sessions.
///
/// Such a batch writes every channel that the sessions are in, and other people decide how large
/// these are. If it were refused, the sessions could never end.
fn is_indivisible(mutations: &[RecordMutation]) -> bool {
    let ends_session = |mutation: &&RecordMutation| {
        mutation.table() == TableId::Session && mutation.plaintext().is_none()
    };
    let changes_account = |mutation: &RecordMutation| mutation.table() == TableId::Account;
    mutations.iter().any(changes_account) || mutations.iter().filter(ends_session).count() == 1
}

/// The bytes of the manifest of a batch without its rows, and of one row without its key and hashes.
const MANIFEST_FIXED_BYTES: usize = 118;
const MANIFEST_ROW_FIXED_BYTES: usize = 26;
const _: () = {
    let largest_row = MANIFEST_ROW_FIXED_BYTES + MAX_STORED_KEY_BYTES + 32 + 32;
    let largest = MANIFEST_FIXED_BYTES + MAX_TRACKED_MUTATIONS * largest_row;
    assert!(largest <= MAX_STORAGE_PLAINTEXT_BYTES);
};

fn manifest_plaintext_bytes(mutations: &[RecordMutation]) -> usize {
    let row_bytes = |mutation: &RecordMutation| {
        let versions = [mutation.before().is_some(), mutation.plaintext().is_some()];
        let hashes = versions.into_iter().filter(|exists| *exists).count() * 32;
        MANIFEST_ROW_FIXED_BYTES + mutation.key().as_bytes().len() + hashes
    };
    MANIFEST_FIXED_BYTES + mutations.iter().map(row_bytes).sum::<usize>()
}

/// Which rows to read. All of them come from the same state of the database.
#[derive(Clone)]
pub struct ReadPlan {
    kind: ReadPlanKind,
}

#[derive(Clone)]
pub(crate) enum ReadPlanKind {
    Exact {
        table: TableId,
        key: StoredKey,
    },
    ExactKeys {
        table: TableId,
        keys: Vec<StoredKey>,
    },
    Range {
        table: TableId,
        start: StoredKey,
        end: StoredKey,
        limit: u16,
        byte_limit: usize,
    },
}

impl ReadPlan {
    /// Reads the rows of 1 to 100 different keys and returns them in the same order.
    ///
    /// Rows that are not there are left out, so a caller has to compare the keys of the result.
    /// If the rows together exceed [`MAX_RANGE_READ_BYTES`], the read is refused.
    pub fn exact_keys(table: TableId, keys: Vec<StoredKey>) -> Result<Self, StorageError> {
        if keys.is_empty() || keys.len() > crate::history_records::MAX_HISTORY_QUERY_MESSAGES {
            return Err(StorageError::LimitExceeded);
        }
        let mut unique = BTreeSet::new();
        for key in &keys {
            crate::table_schema(table).validate_key(key.as_bytes())?;
            if !unique.insert(key) {
                return Err(StorageError::InvalidEncoding);
            }
        }
        Ok(Self {
            kind: ReadPlanKind::ExactKeys { table, keys },
        })
    }

    /// Reads one row.
    #[must_use]
    pub fn exact(table: TableId, key: StoredKey) -> Self {
        Self {
            kind: ReadPlanKind::Exact { table, key },
        }
    }

    /// Reads the rows of `start..end` in the order of their keys.
    ///
    /// A result holds at most `limit` rows (1 to 4,096) and at most `byte_limit` bytes of keys and
    /// sealed records (1 to [`MAX_RANGE_READ_BYTES`]). Only the first row may be larger than the
    /// byte limit: it is then returned alone, so that a reader always gets on.
    /// [`ReadResult::truncated`] says whether more rows follow.
    pub fn range(
        table: TableId,
        start: StoredKey,
        end: StoredKey,
        limit: u16,
        byte_limit: usize,
    ) -> Result<Self, StorageError> {
        if start >= end
            || !(1..=MAX_RANGE_READ_RECORDS).contains(&limit)
            || !(1..=MAX_RANGE_READ_BYTES).contains(&byte_limit)
        {
            return Err(StorageError::LimitExceeded);
        }
        Ok(Self {
            kind: ReadPlanKind::Range {
                table,
                start,
                end,
                limit,
                byte_limit,
            },
        })
    }

    pub(crate) const fn kind(&self) -> &ReadPlanKind {
        &self.kind
    }
}

/// One row that was read. Its record is still sealed.
pub struct ReadRecord {
    /// Table of the row.
    pub table: TableId,
    /// Key of the row.
    pub key: StoredKey,
    /// The sealed record.
    pub sealed_record: Vec<u8>,
}

/// What a read has found.
pub struct ReadResult {
    /// The storage commit sequence of the state that was read.
    pub storage_commit_sequence: u64,
    /// The rows, in the order of their keys or in the one that the plan names.
    pub records: Vec<ReadRecord>,
    /// Whether more rows of the requested range follow the last returned one: the row limit or
    /// the byte limit ended the read. A caller goes on after the last returned key.
    pub truncated: bool,
}

/// One row that a committed batch wrote or deleted.
#[derive(Clone, Eq, PartialEq)]
pub struct CommittedRecord {
    /// Table of the row.
    pub table: TableId,
    /// Key of the row.
    pub key: StoredKey,
    /// The stored record, as the next mutation of this row has to name it. `None` if the batch
    /// deleted the row.
    pub record: Option<ExistingRecord>,
}

/// What a batch that is on the disk has led to.
#[derive(Clone, Eq, PartialEq)]
pub struct CommitReceipt {
    /// The ID of the batch.
    pub transaction_id: TransactionId,
    /// The storage commit sequence after the batch.
    pub storage_commit_sequence: u64,
    /// The state generation after the batch.
    pub state_generation: u64,
    /// Bytes of all records after the commit, as the next batch has to expect them.
    pub logical_database_bytes: u64,
    /// Bytes of all bulk rows after the commit, as the next batch has to expect them.
    pub bulk_database_bytes: u64,
    /// Length of a backup of the state after the commit, as the next batch has to expect it.
    pub backup_stream_bytes: u64,
    /// Every tracked row of the batch in the order of the batch, which is the order of table and
    /// key. Nobody has to read a written row back to change it again.
    pub records: Vec<CommittedRecord>,
    /// How many rows each [`BulkWrite::delete_range`] of the batch deleted, in the order of the
    /// batch.
    pub range_deletions: Vec<u16>,
}

/// What has become of a batch.
pub enum CommitOutcome {
    /// The batch is on the disk.
    Committed(CommitReceipt),
    /// Nothing of the batch is stored, and the storage goes on.
    Rejected(StorageError),
    /// Nobody knows whether the batch is stored. Only a new start of the storage finds out.
    Indeterminate,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_end_of_one_session_or_a_change_of_an_account_may_be_larger_than_a_batch()
    -> Result<(), StorageError> {
        let limits = StorageAccountingLimits {
            current_logical_database_bytes: 1_000_000_000,
            current_bulk_database_bytes: 0,
            current_backup_stream_bytes: 1_000_000_000,
            database_max_bytes: u64::MAX,
            backup_max_bytes: u64::MAX,
        };
        let key = |number: u8| StoredKey::new(vec![number; 16]);
        let stored = |bytes| ExistingRecord::new(1, StorageDigest::from_bytes([4; 32]), bytes);
        let write =
            |table, number, before| RecordMutation::put(table, key(number)?, 1, before, vec![7]);
        let delete = |table, number| {
            let before = stored(MIN_SEALED_RECORD_BYTES)?;
            Ok::<_, StorageError>(RecordMutation::delete(table, key(number)?, before))
        };
        let (account, session) = (TableId::Account, TableId::Session);
        let refused = Err(StorageError::LimitExceeded);
        for (others, expected) in [
            (vec![], refused),
            (vec![delete(TableId::Channel, 3)?], refused),
            (vec![write(session, 1, None)?], refused),
            (vec![delete(session, 1)?], Ok(())),
            (vec![delete(session, 1)?, delete(session, 2)?], refused),
            (
                vec![
                    delete(session, 1)?,
                    delete(session, 2)?,
                    write(account, 3, None)?,
                ],
                Ok(()),
            ),
            (vec![delete(account, 3)?], Ok(())),
        ] {
            let mut rows = others;
            for channel in 1..=2 {
                let before = stored(MAX_BATCH_BYTES / 2)?;
                rows.push(write(TableId::Channel, channel, Some(before))?);
            }
            let result = StorageMutationBatch::preflight_contents(limits, &mut rows, &[]);
            assert_eq!(result, expected);
        }
        Ok(())
    }

    const EMPTY: StorageAccountingLimits = StorageAccountingLimits {
        current_logical_database_bytes: 0,
        current_bulk_database_bytes: 0,
        current_backup_stream_bytes: 0,
        database_max_bytes: u64::MAX,
        backup_max_bytes: u64::MAX,
    };

    fn row(before: Option<ExistingRecord>) -> Result<RecordMutation, StorageError> {
        let key = StoredKey::new(vec![1; 18])?;
        RecordMutation::put(TableId::Conversation, key, 1, before, vec![7; 64])
    }

    fn batch_of(
        limits: StorageAccountingLimits,
        mutations: Vec<RecordMutation>,
    ) -> Result<StorageMutationBatch, StorageError> {
        let head = StorageMutationHead {
            transaction_id: TransactionId::from_bytes([8; 16]),
            expected_storage_commit_sequence: 0,
            expected_state_generation: 0,
            advances_state: true,
        };
        StorageMutationBatch::new(head, limits, mutations, Vec::new())
    }

    #[test]
    fn a_batch_may_fill_both_limits_to_the_last_byte() -> Result<(), StorageError> {
        let batch = batch_of(EMPTY, vec![row(None)?])?;
        let full = StorageAccountingLimits {
            database_max_bytes: batch.resulting_logical_database_bytes(),
            backup_max_bytes: batch.resulting_backup_stream_bytes(),
            ..EMPTY
        };
        let small_database = StorageAccountingLimits {
            database_max_bytes: full.database_max_bytes - 1,
            ..full
        };
        let small_backup = StorageAccountingLimits {
            backup_max_bytes: full.backup_max_bytes - 1,
            ..full
        };
        let refused = Err(StorageError::LimitExceeded);
        for (limits, expected) in [
            (full, Ok(())),
            (small_database, refused),
            (small_backup, refused),
        ] {
            assert_eq!(batch_of(limits, vec![row(None)?]).map(|_| ()), expected);
            let checked = StorageMutationBatch::preflight_contents(limits, &mut [row(None)?], &[]);
            assert_eq!(checked, expected);
        }
        Ok(())
    }

    #[test]
    fn a_batch_names_each_row_once_and_only_rows_that_were_counted() -> Result<(), StorageError> {
        let before = ExistingRecord::new(1, StorageDigest::from_bytes([4; 32]), 256)?;
        for (mut mutations, error) in [
            (vec![row(None)?, row(None)?], StorageError::InvalidEncoding),
            (vec![row(Some(before))?], StorageError::StaleState),
        ] {
            let checked = StorageMutationBatch::preflight_contents(EMPTY, &mut mutations, &[]);
            assert_eq!(checked, Err(error));
            assert_eq!(batch_of(EMPTY, mutations).map(|_| ()), Err(error));
        }
        Ok(())
    }
}
