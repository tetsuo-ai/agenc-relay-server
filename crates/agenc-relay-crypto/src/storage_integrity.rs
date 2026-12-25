//! Purpose-separated authentication for durable storage control records.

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
const GUARD_HASH_LABEL: &[u8] = b"agenc-chat rollback guard hash v1";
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
// Total bytes, label included, that one control-plane digest or MAC may absorb:
// the 16 MiB maximum sealed ciphertext plus 40 bytes of label and framing slack.
const MAX_CONTROL_INPUT_BYTES: usize = 16_777_256;

/// An independently provisioned rollback-guard root key.
pub struct RollbackGuardRootKey(SecretBytes<32>);

impl RollbackGuardRootKey {
    /// Takes ownership of an exact external root key.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }

    /// Compares two guard roots without exposing either key or exiting early.
    #[must_use]
    pub fn matches(&self, other: &Self) -> bool {
        bool::from(self.0.as_bytes().ct_eq(other.0.as_bytes()))
    }
}

/// The immutable context used to derive one database's guard subkeys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageIntegrityContext {
    network_id: NetworkId,
    server_id: ServerId,
    database_instance_id: DatabaseId,
}

impl StorageIntegrityContext {
    /// Creates the complete database-specific derivation context.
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

/// Three purpose-separated keys derived from one guard root.
pub struct StorageIntegrityKeys {
    state_meta: SecretBytes<32>,
    reservation: SecretBytes<32>,
    guard: SecretBytes<32>,
}

/// A fixed SHA-256 commitment to canonical storage bytes.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct StorageDigest([u8; 32]);

impl StorageDigest {
    /// Constructs a digest read from a canonical authenticated object.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the complete digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A fixed HMAC-SHA-256 authenticator.
#[derive(Clone, Copy)]
pub struct StorageAuthenticator([u8; 32]);

impl StorageAuthenticator {
    /// Constructs an authenticator read from a fixed canonical object.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the bytes only for canonical storage encoding.
    #[must_use]
    pub const fn expose_for_storage(&self) -> &[u8; 32] {
        &self.0
    }

    /// Compares authenticators without data-dependent early exit.
    #[must_use]
    pub fn matches(&self, candidate: &Self) -> bool {
        bool::from(self.0.ct_eq(&candidate.0))
    }
}

/// Derives the three exact guard keys for one candidate database instance.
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

/// Authenticates a fixed StateMeta TBS value and its complete header hash.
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

/// The per-process key behind federation query cursors.
pub struct QueryCursorKey(SecretBytes<32>);

impl QueryCursorKey {
    /// Wraps thirty-two bytes drawn from the operating-system CSPRNG at
    /// startup.
    #[must_use]
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretBytes::new(bytes))
    }
}

/// Computes one federation query cursor over its canonical binding TBS.
pub fn authenticate_query_cursor(
    key: &QueryCursorKey,
    encoded_tbs: &[u8],
) -> Result<StorageAuthenticator, CryptoError> {
    keyed_authenticator(&key.0, QUERY_CURSOR_MAC_LABEL, &[encoded_tbs])
}

/// Authenticates one canonical nonce-reservation TBS value.
pub fn authenticate_nonce_reservation(
    keys: &StorageIntegrityKeys,
    encoded_tbs: &[u8],
) -> Result<StorageAuthenticator, CryptoError> {
    keyed_authenticator(&keys.reservation, RESERVATION_MAC_LABEL, &[encoded_tbs])
}

/// Authenticates one canonical external rollback-guard TBS value.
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

/// Hashes a complete canonical database header.
pub fn database_header_hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(HEADER_HASH_LABEL, &[encoded])
}

/// Computes the exact key-check plaintext from a canonical header TBS value.
pub fn database_key_check(encoded_header_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(KEY_CHECK_LABEL, &[encoded_header_tbs])
}

/// Hashes a complete canonical nonce-reservation object.
pub fn nonce_reservation_hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(RESERVATION_HASH_LABEL, &[encoded])
}

/// Hashes a complete canonical rollback guard.
pub fn rollback_guard_hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(GUARD_HASH_LABEL, &[encoded])
}

/// Computes the stable identifier of one complete SealedRecord envelope.
pub fn sealed_record_id(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(SEALED_RECORD_ID_LABEL, &[encoded])
}

/// Hashes one canonical integrity-manifest TBS value.
pub fn integrity_manifest_hash(encoded_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(MANIFEST_HASH_LABEL, &[encoded_tbs])
}

/// Hashes one canonical integrity-checkpoint TBS value.
pub fn integrity_checkpoint_hash(encoded_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(CHECKPOINT_HASH_LABEL, &[encoded_tbs])
}

/// Commits to one integrity-tracked record tuple.
pub fn tracked_record_commitment(encoded_tuple: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(RECORD_COMMITMENT_LABEL, &[encoded_tuple])
}

/// Commits to an ordered complete record set and its exact count.
pub fn tracked_state_digest(commitments: &[StorageDigest]) -> Result<StorageDigest, CryptoError> {
    let mut hasher = TrackedStateHasher::new();
    for commitment in commitments {
        hasher.update(*commitment)?;
    }
    let (_record_count, digest) = hasher.finalize();
    Ok(digest)
}

/// Incremental digest of one canonically ordered tracked record set.
///
/// The number of records ends the digest, so one pass over the records is enough.
pub struct TrackedStateHasher {
    hasher: Sha256,
    record_count: u64,
}

impl TrackedStateHasher {
    /// Starts the digest of a set that has no record yet.
    #[must_use]
    pub fn new() -> Self {
        let mut hasher = Sha256::new();
        hasher.update(TRACKED_STATE_LABEL);
        Self {
            hasher,
            record_count: 0,
        }
    }

    /// Adds the next canonical record commitment.
    pub fn update(&mut self, commitment: StorageDigest) -> Result<(), CryptoError> {
        self.record_count = self
            .record_count
            .checked_add(1)
            .ok_or(CryptoError::Overflow)?;
        self.hasher.update(commitment.as_bytes());
        Ok(())
    }

    /// Returns the number of records and the digest of the records and of their number.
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

/// Hashes the canonical completed-operation identity TBS value.
pub fn storage_operation_id(encoded_identity_tbs: &[u8]) -> Result<StorageDigest, CryptoError> {
    labeled_digest(STORAGE_OPERATION_ID_LABEL, &[encoded_identity_tbs])
}

/// Incremental SHA-256 state for an explicitly bounded backup stream.
pub struct BackupStreamHasher {
    hasher: Sha256,
    bytes_seen: u64,
    maximum_bytes: u64,
}

impl BackupStreamHasher {
    /// Starts a stream digest with a caller-enforced nonzero ceiling.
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

    /// Adds one bounded chunk without retaining the stream in memory.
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

    /// Finishes the unprefixed SHA-256 stream digest.
    #[must_use]
    pub fn finalize(self) -> StorageDigest {
        StorageDigest(self.hasher.finalize().into())
    }

    /// Returns the exact number of bytes incorporated so far.
    #[must_use]
    pub const fn bytes_seen(&self) -> u64 {
        self.bytes_seen
    }
}
