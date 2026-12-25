//! Canonical database identity, accounting, nonce reservation and rollback guard.
//!
//! A database changes in durable steps: a commit, or the reservation of a block of nonces. Every
//! step first writes the control record [`NonceReservationState`] in the transaction of the step
//! and then replaces the guard file next to the database. The guard names the control record by
//! its hash, and the control record names the guard of the step before. An older copy of the
//! database is noticed, because the guard next to it then names a later control record.

use agenc_relay_crypto::{
    StorageAuthenticator, StorageDigest, StorageIntegrityKeys, authenticate_nonce_reservation,
    authenticate_rollback_guard, authenticate_state_meta, database_header_hash,
    nonce_reservation_hash, rollback_guard_hash,
};
use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

use crate::codec::{Decoder, Encoder};
use crate::{DATABASE_FORMAT, MAX_NONCE_DRAWS, SCHEMA_GENERATION, StorageError};

const DATABASE_MAGIC: &[u8; 16] = b"AGENC-ARCD-DB\0\0\0";
const GUARD_MAGIC: &[u8; 20] = b"AGENC-ARCD-GUARD-V1\0";
const HEADER_TBS_BYTES: usize = 126;
/// Exact encoded size of a complete database header.
pub(crate) const DATABASE_HEADER_BYTES: usize = 158;
const NONCE_RESERVATION_TBS_BYTES: usize = 130;
/// Exact encoded size of the control record.
pub(crate) const NONCE_RESERVATION_BYTES: usize = 162;
const ROLLBACK_GUARD_TBS_BYTES: usize = 154;
/// Exact encoded size of the external rollback guard.
pub const ROLLBACK_GUARD_BYTES: usize = 186;
const STATE_META_TBS_BYTES: usize = 122;
/// Exact plaintext size of StateMeta.
pub const STATE_META_BYTES: usize = 154;

/// Immutable deployment identity plus versioned storage generations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatabaseHeaderTbs {
    /// Permanent network identity.
    pub network_id: NetworkId,
    /// Permanent server identity.
    pub server_id: ServerId,
    /// Durable request-continuity incarnation.
    pub server_incarnation: ServerIncarnation,
    /// Fresh identity of this physical database.
    pub database_instance_id: DatabaseId,
    /// Active master-key generation.
    pub storage_key_generation: u32,
    /// Active canonical storage format generation.
    pub schema_generation: u64,
    /// Continuous-state lineage identity.
    pub recovery_epoch: RecoveryEpoch,
}

impl DatabaseHeaderTbs {
    /// Validates one database identity.
    pub fn new(
        network_id: NetworkId,
        server_id: ServerId,
        server_incarnation: ServerIncarnation,
        database_instance_id: DatabaseId,
        storage_key_generation: u32,
        schema_generation: u64,
        recovery_epoch: RecoveryEpoch,
    ) -> Result<Self, StorageError> {
        if storage_key_generation == 0 || schema_generation != SCHEMA_GENERATION {
            return Err(StorageError::UnsupportedVersion);
        }
        Ok(Self {
            network_id,
            server_id,
            server_incarnation,
            database_instance_id,
            storage_key_generation,
            schema_generation,
            recovery_epoch,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(HEADER_TBS_BYTES, HEADER_TBS_BYTES)?;
        encoder.put_fixed(DATABASE_MAGIC)?;
        encoder.put_u16(DATABASE_FORMAT)?;
        encoder.put_fixed(self.network_id.as_bytes())?;
        encoder.put_fixed(self.server_id.as_bytes())?;
        encoder.put_fixed(self.server_incarnation.as_bytes())?;
        encoder.put_fixed(self.database_instance_id.as_bytes())?;
        encoder.put_u32(self.storage_key_generation)?;
        encoder.put_u64(self.schema_generation)?;
        encoder.put_fixed(self.recovery_epoch.as_bytes())?;
        Ok(encoder.finish())
    }

    /// Computes the exact key-check plaintext for this header identity.
    pub fn key_check_plaintext(&self) -> Result<StorageDigest, StorageError> {
        agenc_relay_crypto::database_key_check(&self.encode()?).map_err(StorageError::from)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        if decoder.take(DATABASE_MAGIC.len())? != DATABASE_MAGIC
            || decoder.u16()? != DATABASE_FORMAT
        {
            return Err(StorageError::UnsupportedVersion);
        }
        let value = Self {
            network_id: NetworkId::from_bytes(decoder.array()?),
            server_id: ServerId::from_bytes(decoder.array()?),
            server_incarnation: ServerIncarnation::from_bytes(decoder.array()?),
            database_instance_id: DatabaseId::from_bytes(decoder.array()?),
            storage_key_generation: decoder.u32()?,
            schema_generation: decoder.u64()?,
            recovery_epoch: RecoveryEpoch::from_bytes(decoder.array()?),
        };
        if value.storage_key_generation == 0 || value.schema_generation != SCHEMA_GENERATION {
            return Err(StorageError::UnsupportedVersion);
        }
        Ok(value)
    }
}

/// Complete canonical database header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatabaseHeader {
    tbs: DatabaseHeaderTbs,
    key_check_object_id: StorageDigest,
}

impl DatabaseHeader {
    /// Binds an identity to its exact key-check envelope.
    #[must_use]
    pub const fn new(tbs: DatabaseHeaderTbs, key_check_object_id: StorageDigest) -> Self {
        Self {
            tbs,
            key_check_object_id,
        }
    }

    /// Parses the complete fixed header.
    pub fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        if encoded.len() != DATABASE_HEADER_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let mut decoder = Decoder::new(encoded);
        let tbs = DatabaseHeaderTbs::decode(&mut decoder)?;
        let key_check_object_id = StorageDigest::from_bytes(decoder.array()?);
        decoder.finish()?;
        Ok(Self::new(tbs, key_check_object_id))
    }

    /// Encodes the complete fixed header.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(DATABASE_HEADER_BYTES, DATABASE_HEADER_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.key_check_object_id.as_bytes())?;
        Ok(encoder.finish())
    }

    /// Hashes every header field for guard and StateMeta bindings.
    pub fn complete_hash(&self) -> Result<StorageDigest, StorageError> {
        database_header_hash(&self.encode()?).map_err(StorageError::from)
    }

    /// Returns the immutable and versioned identity fields.
    #[must_use]
    pub const fn tbs(&self) -> &DatabaseHeaderTbs {
        &self.tbs
    }

    /// Returns the required key-check object commitment.
    #[must_use]
    pub const fn key_check_object_id(&self) -> StorageDigest {
        self.key_check_object_id
    }
}

/// What the last durable step of a database left behind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonceReservationTbs {
    /// Identity of this physical database.
    pub database_instance_id: DatabaseId,
    /// Number of nonces reserved so far. No more than that were ever drawn under the storage key
    /// of this database.
    pub nonces_reserved: u64,
    /// Commit sequence of the current StateMeta.
    pub storage_commit_sequence: u64,
    /// Complete database-header hash.
    pub database_header_hash: StorageDigest,
    /// Envelope identifier of the current StateMeta.
    pub state_meta_record_id: StorageDigest,
    /// Hash of the guard of the step before, zero for a new database.
    pub previous_guard_hash: StorageDigest,
}

impl NonceReservationTbs {
    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.nonces_reserved > MAX_NONCE_DRAWS {
            return Err(StorageError::LimitExceeded);
        }
        let mut encoder =
            Encoder::with_capacity(NONCE_RESERVATION_TBS_BYTES, NONCE_RESERVATION_TBS_BYTES)?;
        encoder.put_u16(1)?;
        encoder.put_fixed(self.database_instance_id.as_bytes())?;
        encoder.put_u64(self.nonces_reserved)?;
        encoder.put_u64(self.storage_commit_sequence)?;
        encoder.put_fixed(self.database_header_hash.as_bytes())?;
        encoder.put_fixed(self.state_meta_record_id.as_bytes())?;
        encoder.put_fixed(self.previous_guard_hash.as_bytes())?;
        Ok(encoder.finish())
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        if decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        Ok(Self {
            database_instance_id: DatabaseId::from_bytes(decoder.array()?),
            nonces_reserved: decoder.u64()?,
            storage_commit_sequence: decoder.u64()?,
            database_header_hash: StorageDigest::from_bytes(decoder.array()?),
            state_meta_record_id: StorageDigest::from_bytes(decoder.array()?),
            previous_guard_hash: StorageDigest::from_bytes(decoder.array()?),
        })
    }
}

/// The authenticated control record of a database.
pub struct NonceReservationState {
    tbs: NonceReservationTbs,
    authenticator: StorageAuthenticator,
}

impl NonceReservationState {
    /// Authenticates one control record.
    pub fn authenticate(
        tbs: NonceReservationTbs,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        let authenticator = authenticate_nonce_reservation(keys, &tbs.encode()?)?;
        Ok(Self { tbs, authenticator })
    }

    /// Parses and verifies the exact fixed object.
    pub fn decode_and_verify(
        encoded: &[u8],
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        if encoded.len() != NONCE_RESERVATION_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let mut decoder = Decoder::new(encoded);
        let tbs = NonceReservationTbs::decode(&mut decoder)?;
        let candidate = StorageAuthenticator::from_bytes(decoder.array()?);
        decoder.finish()?;
        let expected = authenticate_nonce_reservation(keys, &tbs.encode()?)?;
        if !expected.matches(&candidate) {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(Self {
            tbs,
            authenticator: candidate,
        })
    }

    /// Encodes the authenticated fixed object.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(NONCE_RESERVATION_BYTES, NONCE_RESERVATION_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.authenticator.expose_for_storage())?;
        Ok(encoder.finish())
    }

    /// Hashes the complete record. The guard names the record by this hash.
    pub fn complete_hash(&self) -> Result<StorageDigest, StorageError> {
        nonce_reservation_hash(&self.encode()?).map_err(StorageError::from)
    }

    /// Returns the authenticated fields.
    #[must_use]
    pub const fn tbs(&self) -> &NonceReservationTbs {
        &self.tbs
    }
}

/// Exact fields stored in the independently authenticated guard file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollbackGuardTbs {
    /// Network identity.
    pub network_id: NetworkId,
    /// Server identity.
    pub server_id: ServerId,
    /// Database instance.
    pub database_instance_id: DatabaseId,
    /// Storage-key generation.
    pub storage_key_generation: u32,
    /// Storage format generation.
    pub schema_generation: u64,
    /// Recovery lineage.
    pub recovery_epoch: RecoveryEpoch,
    /// Commit sequence of the last step.
    pub storage_commit_sequence: u64,
    /// Hash of the control record of the last step.
    pub nonce_reservation_state_hash: StorageDigest,
}

impl RollbackGuardTbs {
    /// Names the control record that belongs to this header.
    pub fn new(
        header: &DatabaseHeader,
        reservation: &NonceReservationState,
    ) -> Result<Self, StorageError> {
        let identity = header.tbs();
        Ok(Self {
            network_id: identity.network_id,
            server_id: identity.server_id,
            database_instance_id: identity.database_instance_id,
            storage_key_generation: identity.storage_key_generation,
            schema_generation: identity.schema_generation,
            recovery_epoch: identity.recovery_epoch,
            storage_commit_sequence: reservation.tbs().storage_commit_sequence,
            nonce_reservation_state_hash: reservation.complete_hash()?,
        })
    }

    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.storage_key_generation == 0 || self.schema_generation != SCHEMA_GENERATION {
            return Err(StorageError::InvalidEncoding);
        }
        let mut encoder =
            Encoder::with_capacity(ROLLBACK_GUARD_TBS_BYTES, ROLLBACK_GUARD_TBS_BYTES)?;
        encoder.put_fixed(GUARD_MAGIC)?;
        encoder.put_u16(1)?;
        encoder.put_fixed(self.network_id.as_bytes())?;
        encoder.put_fixed(self.server_id.as_bytes())?;
        encoder.put_fixed(self.database_instance_id.as_bytes())?;
        encoder.put_u32(self.storage_key_generation)?;
        encoder.put_u64(self.schema_generation)?;
        encoder.put_fixed(self.recovery_epoch.as_bytes())?;
        encoder.put_u64(self.storage_commit_sequence)?;
        encoder.put_fixed(self.nonce_reservation_state_hash.as_bytes())?;
        Ok(encoder.finish())
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        if decoder.take(GUARD_MAGIC.len())? != GUARD_MAGIC || decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let value = Self {
            network_id: NetworkId::from_bytes(decoder.array()?),
            server_id: ServerId::from_bytes(decoder.array()?),
            database_instance_id: DatabaseId::from_bytes(decoder.array()?),
            storage_key_generation: decoder.u32()?,
            schema_generation: decoder.u64()?,
            recovery_epoch: RecoveryEpoch::from_bytes(decoder.array()?),
            storage_commit_sequence: decoder.u64()?,
            nonce_reservation_state_hash: StorageDigest::from_bytes(decoder.array()?),
        };
        let _ = value.encode()?;
        Ok(value)
    }
}

/// Complete independently authenticated rollback guard.
pub struct RollbackGuard {
    tbs: RollbackGuardTbs,
    authenticator: StorageAuthenticator,
}

impl RollbackGuard {
    /// Authenticates the guard's immutable identity before a database is opened writable.
    pub(crate) fn decode_with_root(
        encoded: &[u8],
        root: &agenc_relay_crypto::RollbackGuardRootKey,
    ) -> Result<Self, StorageError> {
        if encoded.len() != ROLLBACK_GUARD_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let tbs = RollbackGuardTbs::decode(&mut Decoder::new(encoded))?;
        let context = agenc_relay_crypto::StorageIntegrityContext::new(
            tbs.network_id,
            tbs.server_id,
            tbs.database_instance_id,
        );
        let keys = agenc_relay_crypto::derive_storage_integrity_keys(root, context)?;
        Self::decode_and_verify(encoded, &keys)
    }

    /// Authenticates one complete guard state.
    pub fn authenticate(
        tbs: RollbackGuardTbs,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        let authenticator = authenticate_rollback_guard(keys, &tbs.encode()?)?;
        Ok(Self { tbs, authenticator })
    }

    /// Parses and verifies one exact guard file.
    pub fn decode_and_verify(
        encoded: &[u8],
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        if encoded.len() != ROLLBACK_GUARD_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let mut decoder = Decoder::new(encoded);
        let tbs = RollbackGuardTbs::decode(&mut decoder)?;
        let candidate = StorageAuthenticator::from_bytes(decoder.array()?);
        decoder.finish()?;
        let expected = authenticate_rollback_guard(keys, &tbs.encode()?)?;
        if !expected.matches(&candidate) {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(Self {
            tbs,
            authenticator: candidate,
        })
    }

    /// Encodes the exact fixed guard.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(ROLLBACK_GUARD_BYTES, ROLLBACK_GUARD_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.authenticator.expose_for_storage())?;
        Ok(encoder.finish())
    }

    /// Hashes the complete authenticated guard.
    pub fn complete_hash(&self) -> Result<StorageDigest, StorageError> {
        rollback_guard_hash(&self.encode()?).map_err(StorageError::from)
    }

    /// Returns the authenticated guard fields.
    #[must_use]
    pub const fn tbs(&self) -> &RollbackGuardTbs {
        &self.tbs
    }
}

/// Authenticated global counters and integrity anchors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateMetaTbs {
    /// Immediate application/checkpoint commit sequence.
    pub storage_commit_sequence: u64,
    /// Latest integrity manifest sequence.
    pub manifest_sequence: u64,
    /// Global logical state generation.
    pub state_generation: u64,
    /// Exact canonical logical database charge.
    pub logical_database_bytes: u64,
    /// Bytes of all bulk rows, counted like the logical charge but not part of it.
    pub bulk_database_bytes: u64,
    /// Exact canonical backup stream length.
    pub backup_stream_bytes: u64,
    /// Active checkpoint cut manifest sequence.
    pub checkpoint_manifest_sequence: u64,
    /// Latest manifest hash.
    pub latest_manifest_hash: StorageDigest,
    /// Active checkpoint hash.
    pub checkpoint_hash: StorageDigest,
}

impl StateMetaTbs {
    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.checkpoint_manifest_sequence > self.manifest_sequence {
            return Err(StorageError::StaleState);
        }
        let mut encoder = Encoder::with_capacity(STATE_META_TBS_BYTES, STATE_META_TBS_BYTES)?;
        encoder.put_u16(1)?;
        encoder.put_u64(self.storage_commit_sequence)?;
        encoder.put_u64(self.manifest_sequence)?;
        encoder.put_u64(self.state_generation)?;
        encoder.put_u64(self.logical_database_bytes)?;
        encoder.put_u64(self.bulk_database_bytes)?;
        encoder.put_u64(self.backup_stream_bytes)?;
        encoder.put_u64(self.checkpoint_manifest_sequence)?;
        encoder.put_fixed(self.latest_manifest_hash.as_bytes())?;
        encoder.put_fixed(self.checkpoint_hash.as_bytes())?;
        Ok(encoder.finish())
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        if decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let value = Self {
            storage_commit_sequence: decoder.u64()?,
            manifest_sequence: decoder.u64()?,
            state_generation: decoder.u64()?,
            logical_database_bytes: decoder.u64()?,
            bulk_database_bytes: decoder.u64()?,
            backup_stream_bytes: decoder.u64()?,
            checkpoint_manifest_sequence: decoder.u64()?,
            latest_manifest_hash: StorageDigest::from_bytes(decoder.array()?),
            checkpoint_hash: StorageDigest::from_bytes(decoder.array()?),
        };
        let _ = value.encode()?;
        Ok(value)
    }
}

/// Complete StateMeta plaintext with independent commit authorization.
pub struct StateMeta {
    tbs: StateMetaTbs,
    authenticator: StorageAuthenticator,
}

impl StateMeta {
    /// Authorizes a complete successor before its database transaction begins.
    pub fn authenticate(
        tbs: StateMetaTbs,
        database_header_hash: StorageDigest,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        let authenticator = authenticate_state_meta(keys, database_header_hash, &tbs.encode()?)?;
        Ok(Self { tbs, authenticator })
    }

    /// Parses and verifies a complete StateMeta plaintext.
    pub fn decode_and_verify(
        encoded: &[u8],
        database_header_hash: StorageDigest,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        if encoded.len() != STATE_META_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let mut decoder = Decoder::new(encoded);
        let tbs = StateMetaTbs::decode(&mut decoder)?;
        let candidate = StorageAuthenticator::from_bytes(decoder.array()?);
        decoder.finish()?;
        let expected = authenticate_state_meta(keys, database_header_hash, &tbs.encode()?)?;
        if !expected.matches(&candidate) {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(Self {
            tbs,
            authenticator: candidate,
        })
    }

    /// Encodes the complete fixed plaintext.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(STATE_META_BYTES, STATE_META_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.authenticator.expose_for_storage())?;
        Ok(encoder.finish())
    }

    /// Returns the authenticated counters and anchors.
    #[must_use]
    pub const fn tbs(&self) -> &StateMetaTbs {
        &self.tbs
    }
}

/// Requires that the control record belongs to this header and that the guard names it.
///
/// The control record is durable before the guard is replaced, so after a crash the guard may
/// still name the record before. `classify_recovery_state` recognizes that case; every other
/// difference means that the files do not belong together.
pub(crate) fn verify_guard_pair(
    header: &DatabaseHeader,
    reservation: &NonceReservationState,
    guard: &RollbackGuard,
) -> Result<(), StorageError> {
    verify_header_binding(header, reservation)?;
    if *guard.tbs() != RollbackGuardTbs::new(header, reservation)? {
        return Err(StorageError::StaleState);
    }
    Ok(())
}

/// Requires that the control record belongs to this header.
pub(crate) fn verify_header_binding(
    header: &DatabaseHeader,
    reservation: &NonceReservationState,
) -> Result<(), StorageError> {
    if reservation.tbs().database_instance_id != header.tbs().database_instance_id
        || reservation.tbs().database_header_hash != header.complete_hash()?
    {
        return Err(StorageError::StaleState);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::{
        RollbackGuardRootKey, StorageIntegrityContext, derive_storage_integrity_keys,
    };

    use super::*;

    #[test]
    fn a_guard_names_one_header_and_one_control_record() -> Result<(), StorageError> {
        let digest = |byte| StorageDigest::from_bytes([byte; 32]);
        let network = NetworkId::from_bytes([80; 32]);
        let server = ServerId::from_bytes([81; 16]);
        let database = DatabaseId::from_bytes([82; 16]);
        let header = DatabaseHeader::new(
            DatabaseHeaderTbs::new(
                network,
                server,
                ServerIncarnation::from_bytes([83; 16]),
                database,
                1,
                SCHEMA_GENERATION,
                RecoveryEpoch::from_bytes([84; 16]),
            )?,
            digest(85),
        );
        let keys = derive_storage_integrity_keys(
            &RollbackGuardRootKey::from_bytes([86; 32]),
            StorageIntegrityContext::new(network, server, database),
        )?;
        let step = NonceReservationTbs {
            database_instance_id: database,
            nonces_reserved: 10,
            storage_commit_sequence: 3,
            database_header_hash: header.complete_hash()?,
            state_meta_record_id: digest(87),
            previous_guard_hash: digest(88),
        };
        let reservation = NonceReservationState::authenticate(step, &keys)?;
        let named = RollbackGuardTbs::new(&header, &reservation)?;
        let verify = |guard| {
            verify_guard_pair(
                &header,
                &reservation,
                &RollbackGuard::authenticate(guard, &keys)?,
            )
        };
        verify(named)?;

        let changes: [fn(&mut RollbackGuardTbs); 7] = [
            |guard| guard.network_id = NetworkId::from_bytes([90; 32]),
            |guard| guard.server_id = ServerId::from_bytes([91; 16]),
            |guard| guard.database_instance_id = DatabaseId::from_bytes([92; 16]),
            |guard| guard.storage_key_generation = 2,
            |guard| guard.recovery_epoch = RecoveryEpoch::from_bytes([93; 16]),
            |guard| guard.storage_commit_sequence = 4,
            |guard| guard.nonce_reservation_state_hash = StorageDigest::from_bytes([94; 32]),
        ];
        for change in changes {
            let mut other = named;
            change(&mut other);
            assert_eq!(verify(other), Err(StorageError::StaleState));
        }
        Ok(())
    }
}
