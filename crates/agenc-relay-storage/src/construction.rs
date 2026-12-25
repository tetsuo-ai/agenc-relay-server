//! The two records that a restore keeps in the database it builds.

use agenc_relay_crypto::{StorageDigest, storage_operation_id};
use agenc_relay_types::DatabaseId;

use crate::codec::{Decoder, Encoder};
use crate::{StorageError, StoredKey};

/// Fixed key of the marker of an unfinished restore.
pub(crate) const STORAGE_CONSTRUCTION_KEY: &[u8] = b"agenc-chat/storage-construction/v1";

const STORAGE_OPERATION_BYTES: usize = 56;
const STORAGE_CONSTRUCTION_BYTES: usize = STORAGE_OPERATION_BYTES + 8;

/// Names one restore: the backup it read and the database it built.
///
/// A finished database keeps this record for good, stored under [`Self::id`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StorageOperation {
    /// Digest of the complete signed backup stream.
    pub(crate) backup_stream_digest: StorageDigest,
    /// When the backup was made, in Unix seconds.
    pub(crate) backup_created_at: u64,
    /// Instance ID of the database that was built.
    pub(crate) database_instance_id: DatabaseId,
}

impl StorageOperation {
    /// Returns the ID that names this restore in receipts and as a stored key.
    pub(crate) fn id(&self) -> Result<StorageDigest, StorageError> {
        Ok(storage_operation_id(&self.encode()?)?)
    }

    /// Returns the key under which the finished database keeps this record.
    pub(crate) fn stored_key(&self) -> Result<StoredKey, StorageError> {
        StoredKey::new(self.id()?.as_bytes().to_vec())
    }

    /// Encodes the record.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(STORAGE_OPERATION_BYTES, STORAGE_OPERATION_BYTES)?;
        self.encode_into(&mut encoder)?;
        Ok(encoder.finish())
    }

    /// Parses one complete record.
    pub(crate) fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        let operation = Self::decode_from(&mut decoder)?;
        decoder.finish()?;
        Ok(operation)
    }

    fn encode_into(&self, encoder: &mut Encoder) -> Result<(), StorageError> {
        encoder.put_fixed(self.backup_stream_digest.as_bytes())?;
        encoder.put_u64(self.backup_created_at)?;
        encoder.put_fixed(self.database_instance_id.as_bytes())
    }

    fn decode_from(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        Ok(Self {
            backup_stream_digest: StorageDigest::from_bytes(decoder.array()?),
            backup_created_at: decoder.u64()?,
            database_instance_id: DatabaseId::from_bytes(decoder.array()?),
        })
    }
}

/// Marks a database that a restore has not finished.
///
/// Every transaction of the restore writes some rows and moves the offset behind the last row
/// it read, so a stopped restore continues exactly where it stopped. The last transaction
/// replaces the marker by its [`StorageOperation`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StorageConstruction {
    /// The restore that is under way.
    pub(crate) operation: StorageOperation,
    /// Offset in the backup stream of the next row to read.
    pub(crate) next_stream_offset: u64,
}

impl StorageConstruction {
    /// Encodes the marker.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder =
            Encoder::with_capacity(STORAGE_CONSTRUCTION_BYTES, STORAGE_CONSTRUCTION_BYTES)?;
        self.operation.encode_into(&mut encoder)?;
        encoder.put_u64(self.next_stream_offset)?;
        Ok(encoder.finish())
    }

    /// Parses one complete marker.
    pub(crate) fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        let operation = StorageOperation::decode_from(&mut decoder)?;
        let next_stream_offset = decoder.u64()?;
        decoder.finish()?;
        Ok(Self {
            operation,
            next_stream_offset,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn operation() -> StorageOperation {
        StorageOperation {
            backup_stream_digest: StorageDigest::from_bytes([1; 32]),
            backup_created_at: 1_700_000_000,
            database_instance_id: DatabaseId::from_bytes([2; 16]),
        }
    }

    #[test]
    fn both_records_round_trip_and_refuse_every_other_length() -> Result<(), StorageError> {
        let operation = operation();
        let marker = StorageConstruction {
            operation,
            next_stream_offset: 3,
        };
        let encoded_operation = operation.encode()?;
        let encoded_marker = marker.encode()?;
        assert_eq!(encoded_operation.len(), STORAGE_OPERATION_BYTES);
        assert_eq!(encoded_marker.len(), STORAGE_CONSTRUCTION_BYTES);
        assert_eq!(StorageOperation::decode(&encoded_operation)?, operation);
        assert_eq!(StorageConstruction::decode(&encoded_marker)?, marker);
        for length in 0..=STORAGE_CONSTRUCTION_BYTES + 1 {
            let bytes = vec![0_u8; length];
            assert_eq!(
                StorageOperation::decode(&bytes).is_ok(),
                length == STORAGE_OPERATION_BYTES
            );
            assert_eq!(
                StorageConstruction::decode(&bytes).is_ok(),
                length == STORAGE_CONSTRUCTION_BYTES
            );
        }
        Ok(())
    }

    #[test]
    fn the_id_names_both_the_backup_and_the_database() -> Result<(), StorageError> {
        let operation = operation();
        let other_backup = StorageOperation {
            backup_stream_digest: StorageDigest::from_bytes([9; 32]),
            ..operation
        };
        let other_database = StorageOperation {
            database_instance_id: DatabaseId::from_bytes([9; 16]),
            ..operation
        };
        assert_ne!(operation.id()?, other_backup.id()?);
        assert_ne!(operation.id()?, other_database.id()?);
        assert_eq!(
            operation.stored_key()?.as_bytes(),
            operation.id()?.as_bytes()
        );
        Ok(())
    }
}
