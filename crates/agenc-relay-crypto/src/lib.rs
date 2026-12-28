#![forbid(unsafe_code)]

//! The cryptography of the relay: which algorithm is used for what, with which label, and the
//! threads that do the slow part of it. The algorithms themselves come from other libraries.
//!
//! What only a relay needs is behind the feature `server`. The rest is what a client shares with
//! it, and builds for a browser as well.

mod entropy;
mod error;
mod hash;
mod sealing;
mod secret;
mod signature;
mod storage;
mod storage_integrity;
#[cfg(feature = "server")]
mod websocket;
#[cfg(feature = "server")]
mod worker;

pub use entropy::OsEntropy;
pub use error::CryptoError;
#[cfg(feature = "server")]
pub use error::CryptoWorkerError;
pub use hash::{
    Digest32, InvitationKey, LoginIndexDigest, LoginIndexKey, LoginIndexKeyId,
    OpaqueFakeCredentialKey, Sha256Stream, derive_fake_credential_id, derive_login_index,
};
pub use sealing::{
    REPLY_OVERHEAD_BYTES, Reply, SEALED_OVERHEAD_BYTES, SEALING_KEY_BYTES,
    SEALING_PUBLIC_KEY_BYTES, SealingKey, SealingPublicKey, open, seal,
};
pub use signature::{
    PUBLIC_KEY_BYTES, PublicKey, SIGNATURE_BYTES, SIGNING_SEED_BYTES, Signature, SignatureDomain,
    SigningKey, sign, verify,
};
pub use storage::{
    DATABASE_BINDING_BYTES, DatabaseBinding, MAX_STORAGE_CIPHERTEXT_BYTES, MAX_STORAGE_KEY_BYTES,
    MAX_STORAGE_PLAINTEXT_BYTES, OpenedStoragePlaintext, SealedStorageRecord, StorageIndex,
    StorageMasterKey, StorageNonce, StorageRecordKey, StorageTable, derive_storage_index,
    derive_storage_record_key, open_storage_record, seal_storage_record,
};
pub use storage_integrity::{
    BackupStreamHasher, QueryCursorKey, RollbackGuardRootKey, StorageAuthenticator, StorageDigest,
    StorageIntegrityContext, StorageIntegrityKeys, TrackedStateHasher, admin_audit_checkpoint_hash,
    admin_audit_event_hash, admin_confirmation_token_hash, authenticate_nonce_reservation,
    authenticate_query_cursor, authenticate_rollback_guard, authenticate_state_meta,
    database_header_hash, database_key_check, derive_storage_integrity_keys,
    integrity_checkpoint_hash, integrity_manifest_hash, maintenance_audit_event_hash,
    nonce_reservation_hash, sealed_record_id, storage_operation_id, tracked_record_commitment,
};
#[cfg(feature = "server")]
pub use websocket::websocket_accept_digest;
#[cfg(feature = "server")]
pub use worker::{
    BoundedCryptoPool, CRYPTO_WORKER_RESERVED_BYTES, CryptoJob, CryptoPoolShutdown,
    CryptoWorkerConfig, JobCancellationToken, JobClass, JobHandle,
};
