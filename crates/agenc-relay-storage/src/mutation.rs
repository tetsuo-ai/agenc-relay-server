//! Owned, prevalidated storage-only mutation and read plans.

use std::collections::BTreeSet;

use agenc_relay_crypto::{MAX_STORAGE_PLAINTEXT_BYTES, StorageDigest};
use agenc_relay_types::TransactionId;
use zeroize::Zeroizing;

use crate::{
    BulkWrite, BulkWriteKind, MAX_BULK_ROWS, MAX_SEALED_RECORD_BYTES, MAX_STORED_KEY_BYTES,
    MAX_TRACKED_MUTATIONS, MIN_SEALED_RECORD_BYTES, StateMetaTbs, StorageError, StorageFaultSite,
    StoredKey, TableId, logical_record_charge,
};

/// Greatest number of key and sealed bytes in one batch: of its tracked rows before and after,
/// and of the bulk rows that it stores. A batch that [nobody can divide](is_indivisible) may have
/// more.
const MAX_BATCH_BYTES: usize = 16_777_216;
/// Greatest rows one consistent range read returns.
const MAX_RANGE_READ_RECORDS: u16 = 4_096;
/// Greatest number of key and record bytes that one read may ask for.
pub const MAX_RANGE_READ_BYTES: usize = 16_777_216;

/// Existing record metadata required to validate replacement/deletion accounting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExistingRecord {
    record_schema: u32,
    sealed_record_id: StorageDigest,
    sealed_record_bytes: u32,
}

impl ExistingRecord {
    /// Validates a current record descriptor.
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

    /// Returns the nonzero record schema.
    #[must_use]
    pub const fn record_schema(self) -> u32 {
        self.record_schema
    }

    /// Returns the complete current envelope identifier.
    #[must_use]
    pub const fn sealed_record_id(self) -> StorageDigest {
        self.sealed_record_id
    }

    /// Returns the complete current envelope length.
    #[must_use]
    pub const fn sealed_record_bytes(self) -> u32 {
        self.sealed_record_bytes
    }
}

/// One complete insertion, replacement, or deletion with no runtime handles.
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
    /// Creates an insertion or replacement from a bounded canonical plaintext.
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

    /// Creates an exact deletion precondition.
    #[must_use]
    pub fn delete(table: TableId, key: StoredKey, before: ExistingRecord) -> Self {
        Self {
            table,
            key,
            kind: RecordMutationKind::Delete { before },
        }
    }

    /// Returns the touched table.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    /// Borrows the exact touched key.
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

    /// Returns the nonzero record codec schema required by the mutation.
    #[must_use]
    pub const fn record_schema(&self) -> u32 {
        match &self.kind {
            RecordMutationKind::Put { record_schema, .. } => *record_schema,
            RecordMutationKind::Delete { before } => before.record_schema,
        }
    }

    /// Reports whether this mutation durably removes its exact prior envelope.
    #[must_use]
    pub const fn is_deletion(&self) -> bool {
        matches!(self.kind, RecordMutationKind::Delete { .. })
    }
}

/// Exact prior accounting state and configured ceilings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageAccountingLimits {
    /// Current authenticated logical database bytes.
    pub current_logical_database_bytes: u64,
    /// Current authenticated bytes of all bulk rows.
    pub current_bulk_database_bytes: u64,
    /// Current authenticated backup stream bytes.
    pub current_backup_stream_bytes: u64,
    /// Configured ceiling of the logical database bytes and the bulk bytes together.
    pub database_max_bytes: u64,
    /// Configured exact backup stream ceiling.
    pub backup_max_bytes: u64,
}

/// The bytes of rows in the database and in a backup.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct StoredBytes {
    pub(crate) database: u64,
    pub(crate) backup: u64,
}

impl StoredBytes {
    /// What a database in this state holds.
    pub(crate) const fn of(state: &StateMetaTbs) -> Self {
        Self {
            database: state
                .logical_database_bytes
                .saturating_add(state.bulk_database_bytes),
            backup: state.backup_stream_bytes,
        }
    }

    /// Bulk rows. A backup does not hold them.
    pub(crate) const fn of_bulk_rows(bytes: u64) -> Self {
        Self {
            database: bytes,
            backup: 0,
        }
    }

    fn of_row(key_len: usize, sealed_bytes: usize) -> Result<Self, StorageError> {
        Ok(Self {
            database: logical_record_charge(key_len, sealed_bytes)?,
            backup: backup_record_charge(key_len, sealed_bytes)?,
        })
    }

    pub(crate) fn plus(self, other: Self) -> Result<Self, StorageError> {
        let sum = |one: u64, other: u64| one.checked_add(other).ok_or(StorageError::Overflow);
        Ok(Self {
            database: sum(self.database, other.database)?,
            backup: sum(self.backup, other.backup)?,
        })
    }

    fn minus(self, other: Self) -> Result<Self, StorageError> {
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
    /// Refuses a batch after which there is more than the ceilings allow, if it makes the limited
    /// rows larger. Any other batch is right even then: otherwise nothing could be deleted once
    /// there is too much, which also happens when a start lowers a ceiling.
    ///
    /// `bulk` is what the bulk rows come to after the batch.
    pub(crate) fn require_room(
        &self,
        after: ResultingBytes,
        bulk: StoredBytes,
    ) -> Result<(), StorageError> {
        let before = StoredBytes {
            database: self.current_logical_database_bytes,
            backup: self.current_backup_stream_bytes,
        }
        .plus(StoredBytes::of_bulk_rows(self.current_bulk_database_bytes))?;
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
    /// One transaction identity bound to the complete batch.
    pub transaction_id: TransactionId,
    /// Expected prior storage commit sequence.
    pub expected_storage_commit_sequence: u64,
    /// Expected prior logical state generation.
    pub expected_state_generation: u64,
    /// Whether the batch raises the logical state generation by one.
    pub advances_state: bool,
}

/// Complete owned mutation handoff accepted by the storage owner.
///
/// It holds mutations of tracked rows, writes to bulk tables, or both, and all of them take
/// effect in one transaction. A batch of bulk writes alone leaves the state generation, the
/// integrity ledger and the backup size as they are.
pub struct StorageMutationBatch {
    transaction_id: TransactionId,
    expected_storage_commit_sequence: u64,
    expected_state_generation: u64,
    resulting_state_generation: u64,
    seal_count: u32,
    expected_logical_database_bytes: u64,
    expected_bulk_database_bytes: u64,
    expected_backup_stream_bytes: u64,
    resulting: ResultingBytes,
    mutations: Vec<RecordMutation>,
    bulk_writes: Vec<BulkWrite>,
    fault_site: Option<StorageFaultSite>,
}

impl StorageMutationBatch {
    /// Recomputes every count and byte bound before accepting an owned batch.
    ///
    /// How much a bulk write adds or frees depends on the rows that are there. The storage owner
    /// therefore checks the database ceiling of a batch with bulk writes again and rejects it
    /// with `LimitExceeded` if the ceiling does not hold.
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

    /// Checks and orders the exact live mutation contents without allocating a
    /// transaction identity. The final constructor repeats this same validation.
    /// `LimitExceeded` here denotes only a count, byte, or accounting ceiling;
    /// malformed contents retain their specific non-resource error.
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
            expected_logical_database_bytes: accounting.current_logical_database_bytes,
            expected_bulk_database_bytes: accounting.current_bulk_database_bytes,
            expected_backup_stream_bytes: accounting.current_backup_stream_bytes,
            resulting: content.resulting,
            mutations,
            bulk_writes,
            fault_site: None,
        })
    }

    /// Returns the one transaction identity bound to the handoff.
    #[must_use]
    pub const fn transaction_id(&self) -> TransactionId {
        self.transaction_id
    }

    /// Returns the expected prior commit sequence.
    #[must_use]
    pub const fn expected_storage_commit_sequence(&self) -> u64 {
        self.expected_storage_commit_sequence
    }

    /// Returns the prior logical generation.
    #[must_use]
    pub const fn expected_state_generation(&self) -> u64 {
        self.expected_state_generation
    }

    /// Returns the logical generation after the batch.
    #[must_use]
    pub const fn resulting_state_generation(&self) -> u64 {
        self.resulting_state_generation
    }

    /// Returns the exact reservation length.
    #[must_use]
    pub const fn seal_count(&self) -> u32 {
        self.seal_count
    }

    /// Returns the authenticated logical charge expected before the batch.
    #[must_use]
    pub const fn expected_logical_database_bytes(&self) -> u64 {
        self.expected_logical_database_bytes
    }

    /// Returns the authenticated bytes of all bulk rows expected before the batch.
    #[must_use]
    pub const fn expected_bulk_database_bytes(&self) -> u64 {
        self.expected_bulk_database_bytes
    }

    /// Returns the authenticated backup-stream length expected before the batch.
    #[must_use]
    pub const fn expected_backup_stream_bytes(&self) -> u64 {
        self.expected_backup_stream_bytes
    }

    /// Returns the recomputed successor logical charge.
    #[must_use]
    pub const fn resulting_logical_database_bytes(&self) -> u64 {
        self.resulting.all.database
    }

    /// Returns the recomputed successor backup size.
    #[must_use]
    pub const fn resulting_backup_stream_bytes(&self) -> u64 {
        self.resulting.all.backup
    }

    /// What the tracked rows come to after the batch.
    pub(crate) const fn resulting(&self) -> ResultingBytes {
        self.resulting
    }

    /// Borrows canonical mutations in table/key order.
    #[must_use]
    pub fn mutations(&self) -> &[RecordMutation] {
        &self.mutations
    }

    /// Borrows the bulk writes in the order in which they take effect.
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
    let before = StoredBytes {
        database: accounting.current_logical_database_bytes,
        backup: accounting.current_backup_stream_bytes,
    };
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
            let manifest_bytes = manifest_plaintext_bytes(mutations)?
                .checked_add(MIN_SEALED_RECORD_BYTES)
                .ok_or(StorageError::Overflow)?;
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

/// Whether the ceilings can refuse a row of this table.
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

fn manifest_plaintext_bytes(mutations: &[RecordMutation]) -> Result<usize, StorageError> {
    let mut bytes = 118_usize;
    for mutation in mutations {
        let before_identifier = if mutation.before().is_some() { 32 } else { 0 };
        let after_identifier = if mutation.plaintext().is_some() {
            32
        } else {
            0
        };
        bytes = bytes
            .checked_add(26)
            .and_then(|value| value.checked_add(mutation.key().as_bytes().len()))
            .and_then(|value| value.checked_add(before_identifier))
            .and_then(|value| value.checked_add(after_identifier))
            .ok_or(StorageError::Overflow)?;
    }
    if bytes > crate::MAX_INTEGRITY_PLAINTEXT_BYTES {
        return Err(StorageError::LimitExceeded);
    }
    Ok(bytes)
}

fn backup_record_charge(key_bytes: usize, sealed_record_bytes: usize) -> Result<u64, StorageError> {
    if (
        key_bytes == 0,
        key_bytes > MAX_STORED_KEY_BYTES,
        !(MIN_SEALED_RECORD_BYTES..=MAX_SEALED_RECORD_BYTES).contains(&sealed_record_bytes),
    ) != (false, false, false)
    {
        return Err(StorageError::LimitExceeded);
    }
    let bytes = 18_usize
        .checked_add(key_bytes)
        .and_then(|value| value.checked_add(sealed_record_bytes))
        .ok_or(StorageError::Overflow)?;
    u64::try_from(bytes).map_err(|_| StorageError::Overflow)
}

/// Bounded consistent read request.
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
    /// Reads 1..100 unique keys in one consistent transaction, preserving input order.
    /// Missing rows are omitted. The caller must verify its expected identities before use.
    /// Unlike range reads, exceeding the aggregate byte ceiling fails the whole read.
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

    /// Creates one exact read request.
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

/// One raw sealed row returned from a consistent read transaction.
pub struct ReadRecord {
    /// Registered table.
    pub table: TableId,
    /// Exact stored key.
    pub key: StoredKey,
    /// Complete canonical SealedRecord bytes.
    pub sealed_record: Vec<u8>,
}

/// Complete bounded consistent-read result.
pub struct ReadResult {
    /// Commit sequence observed by the immutable read transaction.
    pub storage_commit_sequence: u64,
    /// Rows in canonical table/key order.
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

/// Successful durable receipt returned only after guard installation.
#[derive(Clone, Eq, PartialEq)]
pub struct CommitReceipt {
    /// Matching submitted transaction.
    pub transaction_id: TransactionId,
    /// Successive authenticated storage commit sequence.
    pub storage_commit_sequence: u64,
    /// Resulting logical state generation.
    pub state_generation: u64,
    /// Bytes of all records after the commit, as the next batch has to expect them.
    pub logical_database_bytes: u64,
    /// Bytes of all bulk rows after the commit, as the next batch has to expect them.
    pub bulk_database_bytes: u64,
    /// Length of a backup of the state after the commit, as the next batch has to expect it.
    pub backup_stream_bytes: u64,
    /// Complete committed rollback-guard hash.
    pub rollback_guard_hash: StorageDigest,
    /// Every tracked row of the batch in the order of the batch, which is the order of table and
    /// key. Nobody has to read a written row back to change it again.
    pub records: Vec<CommittedRecord>,
    /// How many rows each [`BulkWrite::delete_range`] of the batch deleted, in the order of the
    /// batch.
    pub range_deletions: Vec<u16>,
}

/// Closed storage outcome; uncertainty is never represented as rejection.
pub enum CommitOutcome {
    /// Database commit and committed-guard replacement are durable.
    Committed(CommitReceipt),
    /// The irreversible commit was proven not to have begun.
    Rejected(StorageError),
    /// Persistence may have occurred; the owner is permanently closed.
    Indeterminate,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PersistentRecordValue;

    #[test]
    fn manifest_and_backup_charge_helpers_reject_their_exact_ceilings() -> Result<(), StorageError>
    {
        assert_eq!(
            backup_record_charge(0, MIN_SEALED_RECORD_BYTES),
            Err(StorageError::LimitExceeded),
        );
        assert_eq!(
            backup_record_charge(MAX_STORED_KEY_BYTES + 1, MIN_SEALED_RECORD_BYTES),
            Err(StorageError::LimitExceeded),
        );
        assert_eq!(
            backup_record_charge(1, MIN_SEALED_RECORD_BYTES - 1),
            Err(StorageError::LimitExceeded),
        );
        assert_eq!(
            backup_record_charge(1, MAX_SEALED_RECORD_BYTES + 1),
            Err(StorageError::LimitExceeded),
        );

        let plaintext = PersistentRecordValue::new(
            TableId::EdgeOutbox,
            1,
            1,
            0,
            None,
            Vec::new(),
            crate::ProtocolRecordBody::new(TableId::EdgeOutbox, 1, 1, vec![1])?.encode()?,
        )?
        .encode()?;
        let mut mutations = Vec::new();
        mutations
            .try_reserve_exact(4_100)
            .map_err(|_| StorageError::AllocationFailed)?;
        for index in 0_u64..4_100 {
            let mut key = vec![0_u8; MAX_STORED_KEY_BYTES];
            key.get_mut(..8)
                .ok_or(StorageError::InvalidEncoding)?
                .copy_from_slice(&index.to_be_bytes());
            mutations.push(RecordMutation::put(
                TableId::EdgeOutbox,
                StoredKey::new(key)?,
                1,
                None,
                plaintext.clone(),
            )?);
        }
        assert_eq!(
            manifest_plaintext_bytes(&mutations),
            Err(StorageError::LimitExceeded),
        );
        Ok(())
    }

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

    fn preflight_row(before: Option<ExistingRecord>) -> Result<RecordMutation, StorageError> {
        RecordMutation::put(
            TableId::Conversation,
            StoredKey::new(vec![1; 18])?,
            1,
            before,
            vec![7; 64],
        )
    }

    fn preflight_head() -> StorageMutationHead {
        StorageMutationHead {
            transaction_id: TransactionId::from_bytes([8; 16]),
            expected_storage_commit_sequence: 0,
            expected_state_generation: 0,
            advances_state: true,
        }
    }

    #[test]
    fn exact_preflight_and_constructor_share_logical_and_backup_boundaries()
    -> Result<(), StorageError> {
        let generous = StorageAccountingLimits {
            current_logical_database_bytes: 0,
            current_bulk_database_bytes: 0,
            current_backup_stream_bytes: 0,
            database_max_bytes: u64::MAX,
            backup_max_bytes: u64::MAX,
        };
        let measured = StorageMutationBatch::new(
            preflight_head(),
            generous,
            vec![preflight_row(None)?],
            Vec::new(),
        )?;
        let exact = StorageAccountingLimits {
            database_max_bytes: measured.resulting_logical_database_bytes(),
            backup_max_bytes: measured.resulting_backup_stream_bytes(),
            ..generous
        };
        for (limits, accepted) in [
            (exact, true),
            (
                StorageAccountingLimits {
                    database_max_bytes: exact
                        .database_max_bytes
                        .checked_sub(1)
                        .ok_or(StorageError::Overflow)?,
                    ..exact
                },
                false,
            ),
            (
                StorageAccountingLimits {
                    backup_max_bytes: exact
                        .backup_max_bytes
                        .checked_sub(1)
                        .ok_or(StorageError::Overflow)?,
                    ..exact
                },
                false,
            ),
        ] {
            let preflight =
                StorageMutationBatch::preflight_contents(limits, &mut [preflight_row(None)?], &[]);
            let actual = StorageMutationBatch::new(
                preflight_head(),
                limits,
                vec![preflight_row(None)?],
                Vec::new(),
            );
            assert_eq!(preflight.is_ok(), accepted);
            assert_eq!(actual.is_ok(), accepted);
            if !accepted {
                assert_eq!(preflight, Err(StorageError::LimitExceeded));
                assert_eq!(actual.err(), Some(StorageError::LimitExceeded));
            }
        }
        Ok(())
    }

    #[test]
    fn exact_preflight_preserves_malformed_identity_and_before_image_errors()
    -> Result<(), StorageError> {
        let limits = StorageAccountingLimits {
            current_logical_database_bytes: 0,
            current_bulk_database_bytes: 0,
            current_backup_stream_bytes: 0,
            database_max_bytes: u64::MAX,
            backup_max_bytes: u64::MAX,
        };
        let mut duplicate = vec![preflight_row(None)?, preflight_row(None)?];
        assert_eq!(
            StorageMutationBatch::preflight_contents(limits, &mut duplicate, &[]),
            Err(StorageError::InvalidEncoding)
        );
        assert_eq!(
            StorageMutationBatch::new(preflight_head(), limits, duplicate, Vec::new()).err(),
            Some(StorageError::InvalidEncoding)
        );
        let before = ExistingRecord::new(1, StorageDigest::from_bytes([4; 32]), 256)?;
        let mut invalid_before = vec![preflight_row(Some(before))?];
        assert_eq!(
            StorageMutationBatch::preflight_contents(limits, &mut invalid_before, &[]),
            Err(StorageError::StaleState)
        );
        assert_eq!(
            StorageMutationBatch::new(preflight_head(), limits, invalid_before, Vec::new()).err(),
            Some(StorageError::StaleState)
        );
        Ok(())
    }
}
