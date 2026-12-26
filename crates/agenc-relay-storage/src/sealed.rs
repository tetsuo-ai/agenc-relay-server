//! A sealed row, as the database and a backup hold it.
//!
//! Its content is encrypted. It opens only in the database, in the table and under the key for which
//! it was sealed.

use agenc_relay_crypto::{
    MAX_STORAGE_CIPHERTEXT_BYTES, MAX_STORAGE_PLAINTEXT_BYTES, OpenedStoragePlaintext,
    SealedStorageRecord, StorageDigest, StorageMasterKey, StorageNonce, StorageTable,
    derive_storage_index, derive_storage_record_key, open_storage_record, seal_storage_record,
    sealed_record_id,
};

use crate::codec::{Decoder, Encoder};
use crate::{StorageError, StoredKey, TableId};
use std::borrow::Cow;

const ENVELOPE_VERSION: u16 = 1;
/// What lies before the ciphertext.
const FIXED_ENVELOPE_BYTES: usize = 40;
/// How much longer the ciphertext is than the content.
const TAG_BYTES: usize = 16;
/// The length of a sealed row without content.
pub const MIN_SEALED_RECORD_BYTES: usize = FIXED_ENVELOPE_BYTES + TAG_BYTES;
/// The largest length of a sealed row.
pub const MAX_SEALED_RECORD_BYTES: usize = FIXED_ENVELOPE_BYTES + MAX_STORAGE_CIPHERTEXT_BYTES;

/// Seals the rows of one database with its present key.
pub struct StorageSealContext<'a> {
    master_key: &'a StorageMasterKey,
    binding: agenc_relay_crypto::DatabaseBinding,
    key_generation: u32,
}

impl<'a> StorageSealContext<'a> {
    /// Takes the master key, what tells this database from others, and the number of the key. The
    /// first number is 1.
    pub fn new(
        master_key: &'a StorageMasterKey,
        binding: agenc_relay_crypto::DatabaseBinding,
        key_generation: u32,
    ) -> Result<Self, StorageError> {
        if key_generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            master_key,
            binding,
            key_generation,
        })
    }

    /// Returns the hash of `content` that is the key of its row in this table. Without the master key
    /// nobody can tell what was hashed.
    pub(crate) fn hashed_key(
        &self,
        table: TableId,
        content: &[u8],
    ) -> Result<StoredKey, StorageError> {
        let index = derive_storage_index(
            self.master_key,
            self.binding,
            StorageTable::new(table.as_u16())?,
            self.key_generation,
            content,
        )?;
        StoredKey::new(index.expose_for_storage_key().to_vec())
    }

    /// Seals the content of a row. A nonce must never be used twice.
    pub fn seal(
        &self,
        table: TableId,
        record_schema: u32,
        nonce_bytes: [u8; 24],
        stored_key: &StoredKey,
        plaintext: &[u8],
    ) -> Result<SealedRecord<'static>, StorageError> {
        if plaintext.len() > MAX_STORAGE_PLAINTEXT_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let crypto_table = StorageTable::new(table.as_u16())?;
        let record_key = derive_storage_record_key(
            self.master_key,
            self.binding,
            crypto_table,
            self.key_generation,
        )?;
        let nonce = StorageNonce::from_reserved_bytes(nonce_bytes);
        let sealed = seal_storage_record(
            &record_key,
            nonce,
            record_schema,
            stored_key.as_bytes(),
            plaintext,
        )?;
        Ok(SealedRecord {
            table,
            record_schema,
            key_generation: self.key_generation,
            nonce: nonce_bytes,
            ciphertext: Cow::Owned(sealed.into_bytes()),
        })
    }
}

/// A sealed row.
pub struct SealedRecord<'a> {
    table: TableId,
    record_schema: u32,
    key_generation: u32,
    nonce: [u8; 24],
    ciphertext: Cow<'a, [u8]>,
}

impl<'a> SealedRecord<'a> {
    /// Reads a sealed row. Whether anybody has changed it, only [`Self::open`] finds out.
    pub fn decode(encoded: &'a [u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != ENVELOPE_VERSION {
            return Err(StorageError::UnsupportedVersion);
        }
        let table = TableId::from_u16(decoder.u16()?)?;
        let record_schema = decoder.u32()?;
        let key_generation = decoder.u32()?;
        if record_schema == 0 || key_generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        let nonce = decoder.array()?;
        let ciphertext = decoder.vector_u32(MAX_STORAGE_CIPHERTEXT_BYTES)?;
        decoder.finish()?;
        if ciphertext.len() < TAG_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            table,
            record_schema,
            key_generation,
            nonce,
            ciphertext: Cow::Borrowed(ciphertext),
        })
    }

    /// Returns the content, if the row was sealed for this place and nobody has changed it.
    pub fn open(
        &self,
        master_key: &StorageMasterKey,
        binding: agenc_relay_crypto::DatabaseBinding,
        expected_table: TableId,
        expected_schema: u32,
        expected_key_generation: u32,
        stored_key: &StoredKey,
    ) -> Result<OpenedStoragePlaintext, StorageError> {
        if self.table != expected_table
            || self.record_schema != expected_schema
            || self.key_generation != expected_key_generation
        {
            return Err(StorageError::AuthenticationFailed);
        }
        let table = StorageTable::new(self.table.as_u16())?;
        let key = derive_storage_record_key(master_key, binding, table, self.key_generation)?;
        let nonce = StorageNonce::from_reserved_bytes(self.nonce);
        let ciphertext = SealedStorageRecord::from_slice(&self.ciphertext)?;
        open_storage_record(
            &key,
            &nonce,
            self.record_schema,
            stored_key.as_bytes(),
            &ciphertext,
        )
        .map_err(StorageError::from)
    }

    /// Writes the sealed row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let capacity = FIXED_ENVELOPE_BYTES
            .checked_add(self.ciphertext.len())
            .ok_or(StorageError::Overflow)?;
        let mut encoder = Encoder::with_capacity(capacity, MAX_SEALED_RECORD_BYTES)?;
        encoder.put_u16(ENVELOPE_VERSION)?;
        encoder.put_u16(self.table.as_u16())?;
        encoder.put_u32(self.record_schema)?;
        encoder.put_u32(self.key_generation)?;
        encoder.put_fixed(&self.nonce)?;
        encoder.put_vector_u32(&self.ciphertext)?;
        Ok(encoder.finish())
    }

    /// Returns a hash of the whole sealed row. The integrity ledger names the version of a row by it.
    pub fn record_id(&self) -> Result<StorageDigest, StorageError> {
        sealed_record_id(&self.encode()?).map_err(StorageError::from)
    }

    /// Returns the table of the row.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    /// Returns the version of the format of the content.
    #[must_use]
    pub const fn record_schema(&self) -> u32 {
        self.record_schema
    }

    /// Returns the number of the key with which the row was sealed.
    #[must_use]
    pub const fn key_generation(&self) -> u32 {
        self.key_generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agenc_relay_crypto::DatabaseBinding;
    use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation};

    #[test]
    fn decoding_borrows_the_envelope_ciphertext_and_preserves_authentication()
    -> Result<(), StorageError> {
        let binding = DatabaseBinding::new(
            NetworkId::from_bytes([1; 32]),
            ServerId::from_bytes([2; 16]),
            ServerIncarnation::from_bytes([3; 16]),
            DatabaseId::from_bytes([4; 16]),
        );
        let master = StorageMasterKey::from_bytes([5; 32]);
        let key = StoredKey::new(vec![6; 32])?;
        let source = StorageSealContext::new(&master, binding, 1)?.seal(
            TableId::Account,
            1,
            [7; 24],
            &key,
            b"borrowed storage record",
        )?;
        let encoded = source.encode()?;
        let decoded = SealedRecord::decode(&encoded)?;
        let ciphertext = encoded
            .get(FIXED_ENVELOPE_BYTES..)
            .ok_or(StorageError::InvalidEncoding)?;
        assert_eq!(decoded.ciphertext.as_ptr(), ciphertext.as_ptr());
        assert_eq!(decoded.encode()?, encoded);
        assert_eq!(decoded.record_id()?, source.record_id()?);
        let opened = decoded.open(&master, binding, TableId::Account, 1, 1, &key)?;
        assert_eq!(
            opened.expose_for_storage_codec(),
            b"borrowed storage record"
        );
        assert!(
            decoded
                .open(&master, binding, TableId::Account, 2, 1, &key)
                .is_err()
        );
        let mut tampered = encoded.clone();
        let last = tampered.last_mut().ok_or(StorageError::InvalidEncoding)?;
        *last ^= 1;
        let decoded = SealedRecord::decode(&tampered)?;
        assert!(matches!(
            decoded.open(&master, binding, TableId::Account, 1, 1, &key),
            Err(StorageError::AuthenticationFailed)
        ));
        Ok(())
    }
}
