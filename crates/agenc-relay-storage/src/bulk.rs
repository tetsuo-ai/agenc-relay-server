//! Writes to bulk tables.

use agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES;
use zeroize::Zeroizing;

use crate::{StorageError, StoredKey, TableId, table_schema};

/// Record schema under which every bulk row is sealed; whoever opens one has to name it.
pub const BULK_RECORD_SCHEMA: u32 = 1;

/// One write to a bulk table, see [`TableId::is_bulk`].
///
/// Unlike a [`crate::RecordMutation`] it does not name the row that it replaces or deletes. The
/// bulk writes of a batch take effect one after the other, in the order of the batch.
pub struct BulkWrite {
    table: TableId,
    kind: BulkWriteKind,
}

pub(crate) enum BulkWriteKind {
    Put {
        key: StoredKey,
        plaintext: Zeroizing<Vec<u8>>,
    },
    Delete {
        key: StoredKey,
    },
    DeleteRange {
        start: StoredKey,
        end: StoredKey,
        limit: u16,
    },
}

impl BulkWrite {
    /// Stores a row and replaces the one that has the same key.
    pub fn put(table: TableId, key: StoredKey, plaintext: Vec<u8>) -> Result<Self, StorageError> {
        let plaintext = Zeroizing::new(plaintext);
        validate_bulk_key(table, &key)?;
        if plaintext.len() > MAX_STORAGE_PLAINTEXT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        Ok(Self {
            table,
            kind: BulkWriteKind::Put { key, plaintext },
        })
    }

    /// Deletes the row with this key, if there is one.
    pub fn delete(table: TableId, key: StoredKey) -> Result<Self, StorageError> {
        validate_bulk_key(table, &key)?;
        Ok(Self {
            table,
            kind: BulkWriteKind::Delete { key },
        })
    }

    /// Deletes the first `limit` rows of `start..end` in the order of their keys.
    ///
    /// [`crate::CommitReceipt::range_deletions`] says how many rows that were. If they are fewer
    /// than `limit`, nothing of the range is left.
    pub fn delete_range(
        table: TableId,
        start: StoredKey,
        end: StoredKey,
        limit: u16,
    ) -> Result<Self, StorageError> {
        validate_bulk_key(table, &start)?;
        validate_bulk_key(table, &end)?;
        if start >= end || limit == 0 {
            return Err(StorageError::LimitExceeded);
        }
        Ok(Self {
            table,
            kind: BulkWriteKind::DeleteRange { start, end, limit },
        })
    }

    /// Returns the touched table.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    pub(crate) const fn kind(&self) -> &BulkWriteKind {
        &self.kind
    }
}

fn validate_bulk_key(table: TableId, key: &StoredKey) -> Result<(), StorageError> {
    if !table.is_bulk() {
        return Err(StorageError::InvalidEncoding);
    }
    table_schema(table).validate_key(key.as_bytes())
}
