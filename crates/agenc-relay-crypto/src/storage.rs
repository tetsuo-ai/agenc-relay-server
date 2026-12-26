//! Seals the rows of the database, and hashes names that would show in their keys.

use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::secret::SecretBytes;

const DATABASE_MAGIC: &[u8; 16] = b"AGENC-ARCD-DB\0\0\0";
const DATABASE_FORMAT: u16 = 1;
const STORAGE_SALT_LABEL: &[u8] = b"agenc-chat storage salt v1";
const STORAGE_RECORD_KEY_LABEL: &[u8] = b"agenc-chat storage record key v1";
const STORAGE_INDEX_KEY_LABEL: &[u8] = b"agenc-chat storage table index key v1";
const SEALED_RECORD_LABEL: &[u8] = b"agenc-chat sealed record v1";

/// Length of an encoded [`DatabaseBinding`].
pub const DATABASE_BINDING_BYTES: usize = 98;
/// Longest key of a row, and longest name that is hashed for one.
pub const MAX_STORAGE_KEY_BYTES: usize = 4_096;
/// Longest content of a row before it is sealed.
pub const MAX_STORAGE_PLAINTEXT_BYTES: usize = 16_777_200;
/// Longest content of a row after it is sealed, with its tag of 16 bytes.
pub const MAX_STORAGE_CIPHERTEXT_BYTES: usize = 16_777_216;

/// Which database a row was sealed for. It does not open in another one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatabaseBinding {
    network_id: NetworkId,
    server_id: ServerId,
    server_incarnation: ServerIncarnation,
    database_instance_id: DatabaseId,
}

impl DatabaseBinding {
    /// Names a database by all that tells it from others.
    #[must_use]
    pub const fn new(
        network_id: NetworkId,
        server_id: ServerId,
        server_incarnation: ServerIncarnation,
        database_instance_id: DatabaseId,
    ) -> Self {
        Self {
            network_id,
            server_id,
            server_incarnation,
            database_instance_id,
        }
    }

    /// The incarnation of the server.
    #[must_use]
    pub const fn server_incarnation(self) -> ServerIncarnation {
        self.server_incarnation
    }

    /// The ID of the database.
    #[must_use]
    pub const fn database_instance_id(self) -> DatabaseId {
        self.database_instance_id
    }

    /// Writes it as bytes.
    pub fn encode(self) -> Result<[u8; DATABASE_BINDING_BYTES], CryptoError> {
        let mut encoded = [0_u8; DATABASE_BINDING_BYTES];
        let mut cursor = 0_usize;
        put_fixed(&mut encoded, &mut cursor, DATABASE_MAGIC)?;
        put_fixed(&mut encoded, &mut cursor, &DATABASE_FORMAT.to_be_bytes())?;
        put_fixed(&mut encoded, &mut cursor, self.network_id.as_bytes())?;
        put_fixed(&mut encoded, &mut cursor, self.server_id.as_bytes())?;
        put_fixed(
            &mut encoded,
            &mut cursor,
            self.server_incarnation.as_bytes(),
        )?;
        put_fixed(
            &mut encoded,
            &mut cursor,
            self.database_instance_id.as_bytes(),
        )?;
        if cursor != DATABASE_BINDING_BYTES {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(encoded)
    }
}

fn put_fixed(output: &mut [u8], cursor: &mut usize, bytes: &[u8]) -> Result<(), CryptoError> {
    let end = cursor
        .checked_add(bytes.len())
        .ok_or(CryptoError::Overflow)?;
    let destination = output
        .get_mut(*cursor..end)
        .ok_or(CryptoError::InvalidEncoding)?;
    destination.copy_from_slice(bytes);
    *cursor = end;
    Ok(())
}

/// The number of a table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageTable(u16);

impl StorageTable {
    /// Takes the number of a table, or 0 for the row that shows whether the master key is right.
    pub const fn new(table_id: u16) -> Result<Self, CryptoError> {
        if table_id <= 28 {
            Ok(Self(table_id))
        } else {
            Err(CryptoError::InvalidEncoding)
        }
    }

    /// The number.
    #[must_use]
    pub const fn value(self) -> u16 {
        self.0
    }
}

/// The key from which the keys of all tables are derived.
///
/// ```compile_fail
/// use agenc_relay_crypto::StorageMasterKey;
/// fn require_clone<T: Clone>() {}
/// require_clone::<StorageMasterKey>();
/// ```
///
/// ```compile_fail
/// use agenc_relay_crypto::StorageMasterKey;
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<StorageMasterKey>();
/// ```
pub struct StorageMasterKey(SecretBytes<32>);

impl StorageMasterKey {
    /// Takes the bytes of a key file.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Whether both are the same key. The time that this takes does not tell where they differ.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

/// The key for the rows of one table.
pub struct StorageRecordKey {
    bytes: SecretBytes<32>,
    binding: DatabaseBinding,
    table: StorageTable,
    key_generation: u32,
}

/// The random number with which one row is sealed, and no other.
pub struct StorageNonce(SecretBytes<24>);

impl StorageNonce {
    /// Takes random bytes, which the storage has counted before.
    #[must_use]
    pub fn from_reserved_bytes(bytes: [u8; 24]) -> Self {
        Self(SecretBytes::new(bytes))
    }
}

/// What the key of a row contains in the place of a name.
///
/// It cannot be cloned or formatted, so that it never gets into a log.
///
/// ```compile_fail
/// use agenc_relay_crypto::StorageIndex;
/// fn require_clone<T: Clone>() {}
/// require_clone::<StorageIndex>();
/// ```
///
/// ```compile_fail
/// use agenc_relay_crypto::StorageIndex;
/// fn require_debug<T: core::fmt::Debug>() {}
/// require_debug::<StorageIndex>();
/// ```
///
/// ```compile_fail
/// use agenc_relay_crypto::StorageIndex;
/// fn require_hash<T: core::hash::Hash>() {}
/// require_hash::<StorageIndex>();
/// ```
pub struct StorageIndex(Zeroizing<[u8; 32]>);

impl StorageIndex {
    /// Its bytes, for the key of a row.
    #[must_use]
    pub fn expose_for_storage_key(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The sealed content of a row, with its tag.
pub struct SealedStorageRecord<'a>(Cow<'a, [u8]>);

impl<'a> SealedStorageRecord<'a> {
    /// Takes bytes of a possible length. Only [`open_storage_record`] tells whether they are genuine.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, CryptoError> {
        if !(16..=MAX_STORAGE_CIPHERTEXT_BYTES).contains(&bytes.len()) {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(Self(Cow::Owned(bytes)))
    }

    /// The same without a copy.
    pub fn from_slice(bytes: &'a [u8]) -> Result<Self, CryptoError> {
        if !(16..=MAX_STORAGE_CIPHERTEXT_BYTES).contains(&bytes.len()) {
            return Err(CryptoError::InvalidEncoding);
        }
        Ok(Self(Cow::Borrowed(bytes)))
    }

    /// The bytes. They are copied only if they are borrowed.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0.into_owned()
    }

    /// The bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The content of a row. It is wiped from memory when it goes.
pub struct OpenedStoragePlaintext(Zeroizing<Vec<u8>>);

impl OpenedStoragePlaintext {
    /// The content, for the function that reads it.
    #[must_use]
    pub fn expose_for_storage_codec(&self) -> &[u8] {
        &self.0
    }
}

/// Derives the key for the rows of a table.
pub fn derive_storage_record_key(
    master_key: &StorageMasterKey,
    binding: DatabaseBinding,
    table: StorageTable,
    key_generation: u32,
) -> Result<StorageRecordKey, CryptoError> {
    if key_generation == 0 {
        return Err(CryptoError::InvalidEncoding);
    }
    let key = derive_storage_subkey(
        master_key,
        binding,
        table,
        key_generation,
        STORAGE_RECORD_KEY_LABEL,
    )?;
    Ok(StorageRecordKey {
        bytes: key,
        binding,
        table,
        key_generation,
    })
}

/// Hashes a name for the keys of the rows in a table.
pub fn derive_storage_index(
    master_key: &StorageMasterKey,
    binding: DatabaseBinding,
    table: StorageTable,
    key_generation: u32,
    name: &[u8],
) -> Result<StorageIndex, CryptoError> {
    if key_generation == 0 {
        return Err(CryptoError::InvalidEncoding);
    }
    if name.len() > MAX_STORAGE_KEY_BYTES {
        return Err(CryptoError::LimitExceeded);
    }
    let index_key = derive_storage_subkey(
        master_key,
        binding,
        table,
        key_generation,
        STORAGE_INDEX_KEY_LABEL,
    )?;
    let mut mac = Hmac::<Sha256>::new_from_slice(index_key.as_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    mac.update(name);
    Ok(StorageIndex(Zeroizing::new(
        mac.finalize().into_bytes().into(),
    )))
}

fn derive_storage_subkey(
    master_key: &StorageMasterKey,
    binding: DatabaseBinding,
    table: StorageTable,
    key_generation: u32,
    label: &[u8],
) -> Result<SecretBytes<32>, CryptoError> {
    let binding_bytes = binding.encode()?;
    let mut salt_hash = Sha256::new();
    salt_hash.update(STORAGE_SALT_LABEL);
    salt_hash.update(binding_bytes);
    let salt: [u8; 32] = salt_hash.finalize().into();
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), master_key.0.as_bytes());
    // The info is the label, the u16 table value, and the u32 key generation.
    // The longest label is the 37-byte table index label, so every info needs
    // at most 43 bytes of this fixed 47-byte buffer.
    let mut info = [0_u8; 47];
    let needed = label.len().checked_add(6).ok_or(CryptoError::Overflow)?;
    let Some(info) = info.get_mut(..needed) else {
        return Err(CryptoError::InvalidEncoding);
    };
    let mut cursor = 0_usize;
    put_fixed(info, &mut cursor, label)?;
    put_fixed(info, &mut cursor, &table.value().to_be_bytes())?;
    put_fixed(info, &mut cursor, &key_generation.to_be_bytes())?;
    let mut output = SecretBytes::new([0_u8; 32]);
    hkdf.expand(info, output.as_mut_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(output)
}

/// Seals the content of a row.
pub fn seal_storage_record(
    key: &StorageRecordKey,
    nonce: StorageNonce,
    record_schema: u32,
    stored_database_key: &[u8],
    plaintext: &[u8],
) -> Result<SealedStorageRecord<'static>, CryptoError> {
    validate_record_input(record_schema, stored_database_key, plaintext.len())?;
    let aad = record_aad(key, record_schema, stored_database_key)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.bytes.as_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let nonce_array = XNonce::try_from(nonce.0.as_bytes().as_slice())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let ciphertext = cipher
        .encrypt(
            &nonce_array,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    SealedStorageRecord::from_bytes(ciphertext)
}

/// Opens the content of a row, if nothing has changed: neither its bytes nor its place.
pub fn open_storage_record(
    key: &StorageRecordKey,
    nonce: &StorageNonce,
    record_schema: u32,
    stored_database_key: &[u8],
    ciphertext: &SealedStorageRecord<'_>,
) -> Result<OpenedStoragePlaintext, CryptoError> {
    let plaintext_len = ciphertext
        .as_bytes()
        .len()
        .checked_sub(16)
        .ok_or(CryptoError::InvalidEncoding)?;
    validate_record_input(record_schema, stored_database_key, plaintext_len)?;
    let aad = record_aad(key, record_schema, stored_database_key)?;
    let cipher = XChaCha20Poly1305::new_from_slice(key.bytes.as_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let nonce_array = XNonce::try_from(nonce.0.as_bytes().as_slice())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                &nonce_array,
                Payload {
                    msg: ciphertext.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    Ok(OpenedStoragePlaintext(plaintext))
}

fn validate_record_input(
    record_schema: u32,
    stored_database_key: &[u8],
    plaintext_len: usize,
) -> Result<(), CryptoError> {
    if record_schema == 0 || stored_database_key.len() > MAX_STORAGE_KEY_BYTES {
        return Err(CryptoError::InvalidEncoding);
    }
    if plaintext_len > MAX_STORAGE_PLAINTEXT_BYTES {
        return Err(CryptoError::LimitExceeded);
    }
    Ok(())
}

fn record_aad(
    key: &StorageRecordKey,
    record_schema: u32,
    stored_database_key: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let stored_key_digest: [u8; 32] = Sha256::digest(stored_database_key).into();
    let capacity = SEALED_RECORD_LABEL
        .len()
        .checked_add(DATABASE_BINDING_BYTES)
        .and_then(|length| length.checked_add(42))
        .ok_or(CryptoError::Overflow)?;
    let mut aad = Vec::new();
    aad.try_reserve_exact(capacity)
        .map_err(|_| CryptoError::AllocationFailed)?;
    aad.extend_from_slice(SEALED_RECORD_LABEL);
    aad.extend_from_slice(&key.binding.encode()?);
    aad.extend_from_slice(&key.table.value().to_be_bytes());
    aad.extend_from_slice(&record_schema.to_be_bytes());
    aad.extend_from_slice(&key.key_generation.to_be_bytes());
    aad.extend_from_slice(&stored_key_digest);
    Ok(aad)
}

#[cfg(test)]
mod tests {
    use agenc_relay_types::{DatabaseId, NetworkId, ServerId, ServerIncarnation};

    use super::{
        CryptoError, DatabaseBinding, MAX_STORAGE_CIPHERTEXT_BYTES, MAX_STORAGE_PLAINTEXT_BYTES,
        SealedStorageRecord, StorageMasterKey, StorageNonce, StorageTable,
        derive_storage_record_key, derive_storage_subkey, open_storage_record, put_fixed,
        seal_storage_record, validate_record_input,
    };

    fn binding() -> DatabaseBinding {
        DatabaseBinding::new(
            NetworkId::from_bytes([1_u8; 32]),
            ServerId::from_bytes([2_u8; 16]),
            ServerIncarnation::from_bytes([3_u8; 16]),
            DatabaseId::from_bytes([4_u8; 16]),
        )
    }

    #[test]
    fn sealed_bytes_have_a_possible_length_and_are_not_copied_without_need()
    -> Result<(), CryptoError> {
        let bytes = vec![0; MAX_STORAGE_CIPHERTEXT_BYTES + 1];
        for size in [
            0,
            15,
            16,
            MAX_STORAGE_CIPHERTEXT_BYTES,
            MAX_STORAGE_CIPHERTEXT_BYTES + 1,
        ] {
            let input = bytes.get(..size).ok_or(CryptoError::InvalidEncoding)?;
            let record = SealedStorageRecord::from_slice(input);
            if (16..=MAX_STORAGE_CIPHERTEXT_BYTES).contains(&size) {
                let record = record?;
                assert_eq!(record.as_bytes().as_ptr(), input.as_ptr());
                assert_eq!(record.as_bytes().len(), size);
            } else {
                assert!(matches!(record, Err(CryptoError::InvalidEncoding)));
            }
        }
        let owned = vec![1; 16];
        let original = owned.as_ptr();
        let moved = SealedStorageRecord::from_bytes(owned)?.into_bytes();
        assert_eq!(moved.as_ptr(), original);
        let copied = SealedStorageRecord::from_slice(&moved)?.into_bytes();
        assert_eq!(copied, moved);
        assert_ne!(copied.as_ptr(), moved.as_ptr());
        Ok(())
    }

    #[test]
    fn borrowed_bytes_open_only_with_their_key_and_unchanged() -> Result<(), CryptoError> {
        let key = derive_storage_record_key(
            &StorageMasterKey::from_bytes([7; 32]),
            binding(),
            StorageTable::new(3)?,
            1,
        )?;
        let nonce = StorageNonce::from_reserved_bytes([8; 24]);
        let sealed = seal_storage_record(&key, nonce, 1, b"key", b"borrowed plaintext")?;
        let nonce = StorageNonce::from_reserved_bytes([8; 24]);
        let borrowed = SealedStorageRecord::from_slice(sealed.as_bytes())?;
        let opened = open_storage_record(&key, &nonce, 1, b"key", &borrowed)?;
        assert_eq!(opened.expose_for_storage_codec(), b"borrowed plaintext");
        assert!(matches!(
            open_storage_record(&key, &nonce, 1, b"another-key", &borrowed),
            Err(CryptoError::AuthenticationFailed)
        ));
        let mut tampered = sealed.into_bytes();
        let last = tampered.last_mut().ok_or(CryptoError::InvalidEncoding)?;
        *last ^= 1;
        let borrowed = SealedStorageRecord::from_slice(&tampered)?;
        assert!(matches!(
            open_storage_record(&key, &nonce, 1, b"key", &borrowed),
            Err(CryptoError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn what_is_too_long_is_refused_and_nothing_is_written() {
        let mut output = [9_u8; 1];
        let mut overflowing_cursor = usize::MAX;
        assert_eq!(
            put_fixed(&mut output, &mut overflowing_cursor, &[1]),
            Err(CryptoError::Overflow)
        );
        assert_eq!(output, [9]);
        assert_eq!(overflowing_cursor, usize::MAX);

        let mut short_cursor = 1_usize;
        assert_eq!(
            put_fixed(&mut output, &mut short_cursor, &[1]),
            Err(CryptoError::InvalidEncoding)
        );
        assert_eq!(output, [9]);
        assert_eq!(short_cursor, 1);

        assert_eq!(
            validate_record_input(1, b"key", MAX_STORAGE_PLAINTEXT_BYTES + 1),
            Err(CryptoError::LimitExceeded)
        );
        assert_eq!(
            derive_storage_subkey(
                &StorageMasterKey::from_bytes([7_u8; 32]),
                binding(),
                StorageTable(3),
                1,
                &[0_u8; 42],
            )
            .err(),
            Some(CryptoError::InvalidEncoding)
        );
    }
}
