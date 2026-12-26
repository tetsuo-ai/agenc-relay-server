//! Hashes and codes that show whether a database is complete, unchanged and the newest one.

use agenc_relay_types::{DatabaseId, NetworkId, ServerId};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

use crate::CryptoError;
use crate::secret::SecretBytes;

const GUARD_SALT_LABEL: &[u8] = b"agenc-chat rollback guard salt v1";
const STATE_META_KEY_LABEL: &[u8] = b"agenc-chat state meta authorization key v1";
const RESERVATION_KEY_LABEL: &[u8] = b"agenc-chat nonce reservation mac key v1";
const GUARD_KEY_LABEL: &[u8] = b"agenc-chat rollback guard file mac key v1";
const STATE_META_MAC_LABEL: &[u8] = b"agenc-chat state meta commit authorization v1";
const RESERVATION_MAC_LABEL: &[u8] = b"agenc-chat nonce reservation state mac v1";
const GUARD_MAC_LABEL: &[u8] = b"agenc-chat rollback guard mac v1";
const QUERY_CURSOR_MAC_LABEL: &[u8] = b"agenc-chat query cursor v1";
const HEADER_HASH_LABEL: &[u8] = b"agenc-chat complete database header v1";
const KEY_CHECK_LABEL: &[u8] = b"agenc-chat database header v1";
const RESERVATION_HASH_LABEL: &[u8] = b"agenc-chat nonce reservation state hash v1";
const SEALED_RECORD_ID_LABEL: &[u8] = b"agenc-chat sealed record id v1";
const MANIFEST_HASH_LABEL: &[u8] = b"agenc-chat integrity manifest v1";
const CHECKPOINT_HASH_LABEL: &[u8] = b"agenc-chat integrity checkpoint v1";
const RECORD_COMMITMENT_LABEL: &[u8] = b"agenc-chat tracked record commitment v1";
const TRACKED_STATE_LABEL: &[u8] = b"agenc-chat tracked state digest v1";
const ADMIN_CONFIRMATION_TOKEN_LABEL: &[u8] = b"agenc-chat admin confirmation token v1";
const ADMIN_AUDIT_EVENT_LABEL: &[u8] = b"agenc-chat admin audit event v1";
const MAINTENANCE_AUDIT_EVENT_LABEL: &[u8] = b"agenc-chat maintenance audit event v1";
/// Length of the content of every maintenance event.
const MAINTENANCE_AUDIT_TBS_BYTES: usize = 358;
const ADMIN_AUDIT_CHECKPOINT_LABEL: &[u8] = b"agenc-chat admin audit checkpoint v1";
/// Longest content of an administration event: every fixed field, a confirmation token hash and the
/// longest command, which has 592 bytes.
const MAX_ADMIN_AUDIT_TBS_BYTES: usize = 4_217;
/// Length of the content of every audit checkpoint.
const ADMIN_AUDIT_CHECKPOINT_TBS_BYTES: usize = 194;
const STORAGE_OPERATION_ID_LABEL: &[u8] = b"agenc-chat completed storage operation id v1";
/// Most bytes that go into one hash or code, with its label. Sealed rows are the longest.
const MAX_CONTROL_INPUT_BYTES: usize = 16_777_256;

/// The key from which the keys for the counters of a database and for its guard are derived.
pub struct RollbackGuardRootKey(SecretBytes<32>);

impl RollbackGuardRootKey {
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

/// The database that [`StorageIntegrityKeys`] are for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageIntegrityContext {
    network_id: NetworkId,
    server_id: ServerId,
    database_instance_id: DatabaseId,
}

impl StorageIntegrityContext {
    /// Names a database.
    #[must_use]
    pub const fn new(
        network_id: NetworkId,
        server_id: ServerId,
        database_instance_id: DatabaseId,
    ) -> Self {
        Self {
            network_id,
            server_id,
            database_instance_id,
        }
    }
}

/// The keys of one database for its counters, its control record and its guard.
pub struct StorageIntegrityKeys {
    state_meta: SecretBytes<32>,
    reservation: SecretBytes<32>,
    guard: SecretBytes<32>,
}

/// A SHA-256 hash of something that is stored.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StorageDigest([u8; 32]);

impl StorageDigest {
    /// Takes the bytes from something that is stored.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Its bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A code that only the holder of a key can compute.
#[derive(Clone, Copy)]
pub struct StorageAuthenticator([u8; 32]);

impl StorageAuthenticator {
    /// Takes the bytes from something that is stored.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Its bytes, to store them.
    #[must_use]
    pub const fn expose_for_storage(&self) -> &[u8; 32] {
        &self.0
    }

    /// Whether both are the same code. The time that this takes does not tell where they differ.
    #[must_use]
    pub fn matches(&self, candidate: &Self) -> bool {
        bool::from(self.0.ct_eq(&candidate.0))
    }
}

/// Derives the keys of one database.
pub fn derive_storage_integrity_keys(
    root: &RollbackGuardRootKey,
    context: StorageIntegrityContext,
) -> Result<StorageIntegrityKeys, CryptoError> {
    let mut salt_hasher = Sha256::new();
    salt_hasher.update(GUARD_SALT_LABEL);
    salt_hasher.update(context.network_id.as_bytes());
    salt_hasher.update(context.server_id.as_bytes());
    salt_hasher.update(context.database_instance_id.as_bytes());
    let salt = salt_hasher.finalize();
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), root.0.as_bytes());
    Ok(StorageIntegrityKeys {
        state_meta: expand_key(&hkdf, STATE_META_KEY_LABEL)?,
        reservation: expand_key(&hkdf, RESERVATION_KEY_LABEL)?,
        guard: expand_key(&hkdf, GUARD_KEY_LABEL)?,
    })
}

fn expand_key(hkdf: &Hkdf<Sha256>, label: &[u8]) -> Result<SecretBytes<32>, CryptoError> {
    let mut output = SecretBytes::new([0_u8; 32]);
    hkdf.expand(label, output.as_mut_bytes())
        .map_err(|_| CryptoError::InvalidEncoding)?;
    Ok(output)
}

/// Computes the code of the counters of a database. It covers the header too.
pub fn authenticate_state_meta(
    keys: &StorageIntegrityKeys,
    database_header_hash: StorageDigest,
    encoded_tbs: &[u8],
) -> Result<StorageAuthenticator, CryptoError> {
    keyed_authenticator(
        &keys.state_meta,
        STATE_META_MAC_LABEL,
        &[database_header_hash.as_bytes(), encoded_tbs],
    )
}

/// The key for the cursors with which an edge asks for the next page of an answer.
pub struct QueryCursorKey(SecretBytes<32>);

impl QueryCursorKey {
    /// Takes 32 random bytes.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }
}

/// Computes a cursor over everything that it is good for.
pub fn authenticate_query_cursor(
    key: &QueryCursorKey,
    encoded_tbs: &[u8],
) -> Result<StorageAuthenticator, CryptoError> {
    keyed_authenticator(&key.0, QUERY_CURSOR_MAC_LABEL, &[encoded_tbs])
}

/// Computes the code of a control record.
pub fn authenticate_nonce_reservation(
    keys: &StorageIntegrityKeys,
    encoded_tbs: &[u8],
) -> Result<StorageAuthenticator, CryptoError> {
    keyed_authenticator(&keys.reservation, RESERVATION_MAC_LABEL, &[encoded_tbs])
}

/// Computes the code of a guard.
pub fn authenticate_rollback_guard(
    keys: &StorageIntegrityKeys,
    encoded_tbs: &[u8],
) -> Result<StorageAuthenticator, CryptoError> {
    keyed_authenticator(&keys.guard, GUARD_MAC_LABEL, &[encoded_tbs])
}

fn keyed_authenticator(
    key: &SecretBytes<32>,
    label: &[u8],
    parts: &[&[u8]],
) -> Result<StorageAuthenticator, CryptoError> {
    let length = parts.iter().try_fold(label.len(), |total, part| {
        total.checked_add(part.len()).ok_or(CryptoError::Overflow)
    })?;
    if length > MAX_CONTROL_INPUT_BYTES {
        return Err(CryptoError::LimitExceeded);
    }
    let mut mac =
        Hmac::<Sha256>::new_from_slice(key.as_bytes()).map_err(|_| CryptoError::InvalidEncoding)?;
    mac.update(label);
    for part in parts {
        mac.update(part);
    }
    Ok(StorageAuthenticator(mac.finalize().into_bytes().into()))
}

fn labeled_digest(label: &[u8], parts: &[&[u8]]) -> Result<StorageDigest, CryptoError> {
    let length = parts.iter().try_fold(label.len(), |total, part| {
        total.checked_add(part.len()).ok_or(CryptoError::Overflow)
    })?;
    if length > MAX_CONTROL_INPUT_BYTES {
        return Err(CryptoError::LimitExceeded);
    }
    let mut hasher = Sha256::new();
    hasher.update(label);
    for part in parts {
        hasher.update(part);
    }
    Ok(StorageDigest(hasher.finalize().into()))
}

/// Hashes the header of a database.
pub fn database_header_hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(HEADER_HASH_LABEL, &[encoded])
}

/// Computes what a database contains sealed, so that a wrong master key is noticed.
pub fn database_key_check(encoded_header_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(KEY_CHECK_LABEL, &[encoded_header_tbs])
}

/// Hashes a control record.
pub fn nonce_reservation_hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(RESERVATION_HASH_LABEL, &[encoded])
}

/// Names a sealed row by its hash.
pub fn sealed_record_id(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(SEALED_RECORD_ID_LABEL, &[encoded])
}

/// Hashes a manifest.
pub fn integrity_manifest_hash(encoded_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(MANIFEST_HASH_LABEL, &[encoded_tbs])
}

/// Hashes a checkpoint of the tracked rows.
pub fn integrity_checkpoint_hash(encoded_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(CHECKPOINT_HASH_LABEL, &[encoded_tbs])
}

/// Hashes a tracked row for [`TrackedStateHasher`].
pub fn tracked_record_commitment(encoded_tuple: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(RECORD_COMMITMENT_LABEL, &[encoded_tuple])
}

/// Computes the digest of all tracked rows at once.
pub fn tracked_state_digest(commitments: &[StorageDigest]) -> Result<StorageDigest, CryptoError> {
    let mut hasher = TrackedStateHasher::new();
    for commitment in commitments {
        hasher.update(*commitment)?;
    }
    let (_record_count, digest) = hasher.finalize();
    Ok(digest)
}

/// Computes the digest of all tracked rows, one after the other in the order of their keys.
///
/// The number of rows ends the digest, so one pass over the rows is enough.
pub struct TrackedStateHasher {
    hasher: Sha256,
    record_count: u64,
}

impl TrackedStateHasher {
    /// Starts without any rows.
    #[must_use]
    pub fn new() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(TRACKED_STATE_LABEL);
        Self {
            hasher,
            record_count: 0,
        }
    }

    /// Adds the hash of the next row.
    pub fn update(&mut self, commitment: StorageDigest) -> Result<(), CryptoError> {
        self.record_count = self
            .record_count
            .checked_add(1)
            .ok_or(CryptoError::Overflow)?;
        self.hasher.update(commitment.as_bytes());
        Ok(())
    }

    /// The number of rows, and the digest of the rows and of their number.
    #[must_use]
    pub fn finalize(mut self) -> (u64, StorageDigest) {
        self.hasher.update(self.record_count.to_be_bytes());
        (
            self.record_count,
            StorageDigest(self.hasher.finalize().into()),
        )
    }
}

impl Default for TrackedStateHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Hashes the token that confirms an administration command.
///
/// The operator signs this hash. The token itself is never signed or stored.
pub fn admin_confirmation_token_hash(token: &[u8; 16]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(ADMIN_CONFIRMATION_TOKEN_LABEL, &[token])
}

/// Hashes the content of one administration event of the audit log.
///
/// The administration crate owns the encoding (`AdminAuditEventTbs`). This function adds the label
/// and refuses contents that are empty or longer than any event can be.
pub fn admin_audit_event_hash(encoded_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    if encoded_tbs.is_empty() || encoded_tbs.len() > MAX_ADMIN_AUDIT_TBS_BYTES {
        return Err(CryptoError::LimitExceeded);
    }
    labeled_digest(ADMIN_AUDIT_EVENT_LABEL, &[encoded_tbs])
}

/// Hashes the content of one maintenance event of the audit log.
///
/// The administration crate owns the encoding (`MaintenanceAuditEventTbs`), which has one length.
pub fn maintenance_audit_event_hash(encoded_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    if encoded_tbs.len() != MAINTENANCE_AUDIT_TBS_BYTES {
        return Err(CryptoError::InvalidEncoding);
    }
    labeled_digest(MAINTENANCE_AUDIT_EVENT_LABEL, &[encoded_tbs])
}

/// Hashes the content of one audit checkpoint.
///
/// The administration crate owns the encoding (`AdminAuditCheckpointTbs`), which has one length.
pub fn admin_audit_checkpoint_hash(encoded_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    if encoded_tbs.len() != ADMIN_AUDIT_CHECKPOINT_TBS_BYTES {
        return Err(CryptoError::InvalidEncoding);
    }
    labeled_digest(ADMIN_AUDIT_CHECKPOINT_LABEL, &[encoded_tbs])
}

/// Names a restore by the hash of what it has read and built.
pub fn storage_operation_id(encoded_identity_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(STORAGE_OPERATION_ID_LABEL, &[encoded_identity_tbs])
}

/// SHA-256 over a backup, which may not be longer than expected.
pub struct BackupStreamHasher {
    hasher: Sha256,
    bytes_seen: u64,
    maximum_bytes: u64,
}

impl BackupStreamHasher {
    /// Starts without any bytes and takes no more than `maximum_bytes`.
    pub fn new(maximum_bytes: u64) -> Result<Self, CryptoError> {
        if maximum_bytes == 0 {
            return Err(CryptoError::LimitExceeded);
        }
        Ok(Self {
            hasher: Sha256::new(),
            bytes_seen: 0,
            maximum_bytes,
        })
    }

    /// Adds the next bytes.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), CryptoError> {
        let chunk_bytes = u64::try_from(chunk.len()).map_err(|_| CryptoError::Overflow)?;
        let next = self
            .bytes_seen
            .checked_add(chunk_bytes)
            .ok_or(CryptoError::Overflow)?;
        if next > self.maximum_bytes {
            return Err(CryptoError::LimitExceeded);
        }
        self.hasher.update(chunk);
        self.bytes_seen = next;
        Ok(())
    }

    /// The hash of all bytes.
    #[must_use]
    pub fn finalize(self) -> StorageDigest {
        StorageDigest(self.hasher.finalize().into())
    }

    /// The number of bytes so far.
    #[must_use]
    pub const fn bytes_seen(&self) -> u64 {
        self.bytes_seen
    }
}
