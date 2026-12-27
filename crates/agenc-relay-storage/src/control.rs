//! What the storage writes down about the database itself: its header, its counters and the guard.
//!
//! A database changes in durable steps: a commit, or the reservation of a block of nonces. Every
//! step writes the control record [`NonceReservationState`] in its transaction. The guard is a file
//! next to the database. It names a step that the database has reached, with its numbers and the
//! hash of its control record. An older copy of the database is noticed, because it has not come
//! as far as the guard says.

use agenc_relay_crypto::{
    DatabaseBinding, RollbackGuardRootKey, StorageAuthenticator, StorageDigest,
    StorageIntegrityContext, StorageIntegrityKeys, authenticate_nonce_reservation,
    authenticate_rollback_guard, authenticate_state_meta, database_header_hash,
    derive_storage_integrity_keys, nonce_reservation_hash,
};
use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

use crate::codec::{Decoder, Encoder};
use crate::{DATABASE_FORMAT, MAX_NONCE_DRAWS, SCHEMA_GENERATION, StorageError};

const DATABASE_MAGIC: &[u8; 16] = b"AGENC-ARCD-DB\0\0\0";
const GUARD_MAGIC: &[u8; 20] = b"AGENC-ARCD-GUARD-V1\0";
const HEADER_TBS_BYTES: usize = 126;
pub(crate) const DATABASE_HEADER_BYTES: usize = 158;
const NONCE_RESERVATION_TBS_BYTES: usize = 98;
pub(crate) const NONCE_RESERVATION_BYTES: usize = 130;
const ROLLBACK_GUARD_TBS_BYTES: usize = 162;
pub(crate) const ROLLBACK_GUARD_BYTES: usize = 194;
const STATE_META_TBS_BYTES: usize = 122;
/// The length of a [`StateMeta`].
pub const STATE_META_BYTES: usize = 154;

/// What tells this database from every other one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatabaseHeaderTbs {
    /// The network of the relay.
    pub network_id: NetworkId,
    /// The relay.
    pub server_id: ServerId,
    /// Names the database to other relays. New after a restore.
    pub server_incarnation: ServerIncarnation,
    /// The database. A restore makes a new one.
    pub database_instance_id: DatabaseId,
    /// The number of the key with which rows are sealed. The first one is 1.
    pub storage_key_generation: u32,
    /// The version of what the tables hold.
    pub schema_generation: u64,
    /// Names the unbroken history of the data. New after a restore.
    pub recovery_epoch: RecoveryEpoch,
}

impl DatabaseHeaderTbs {
    /// Takes the values for a new database.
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

    /// Returns the name of the database that the seal of each row contains.
    pub(crate) const fn binding(&self) -> DatabaseBinding {
        DatabaseBinding::new(
            self.network_id,
            self.server_id,
            self.server_incarnation,
            self.database_instance_id,
        )
    }

    /// Returns the keys that authenticate the counters, the control record and the guard.
    pub(crate) fn integrity_keys(
        &self,
        root: &RollbackGuardRootKey,
    ) -> Result<StorageIntegrityKeys, StorageError> {
        let context = StorageIntegrityContext::new(
            self.network_id,
            self.server_id,
            self.database_instance_id,
        );
        derive_storage_integrity_keys(root, context).map_err(StorageError::from)
    }

    /// Returns the known value that the row of the table `key_check` has to hold.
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

/// The header of a database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DatabaseHeader {
    tbs: DatabaseHeaderTbs,
    key_check_object_id: StorageDigest,
}

impl DatabaseHeader {
    /// Adds the hash of the sealed row in the table `key_check`.
    #[must_use]
    pub const fn new(tbs: DatabaseHeaderTbs, key_check_object_id: StorageDigest) -> Self {
        Self {
            tbs,
            key_check_object_id,
        }
    }

    /// Reads a header.
    pub fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        let tbs = DatabaseHeaderTbs::decode(&mut decoder)?;
        let key_check_object_id = StorageDigest::from_bytes(decoder.array()?);
        decoder.finish()?;
        Ok(Self::new(tbs, key_check_object_id))
    }

    /// Writes the header.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(DATABASE_HEADER_BYTES, DATABASE_HEADER_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.key_check_object_id.as_bytes())?;
        Ok(encoder.finish())
    }

    /// Returns the hash by which other records name this header.
    pub fn complete_hash(&self) -> Result<StorageDigest, StorageError> {
        database_header_hash(&self.encode()?).map_err(StorageError::from)
    }

    /// Returns what tells the database from others.
    #[must_use]
    pub const fn tbs(&self) -> &DatabaseHeaderTbs {
        &self.tbs
    }

    /// Returns the hash of the sealed row in the table `key_check`.
    #[must_use]
    pub const fn key_check_object_id(&self) -> StorageDigest {
        self.key_check_object_id
    }
}

/// What the last durable step of a database left behind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NonceReservationTbs {
    /// The database.
    pub database_instance_id: DatabaseId,
    /// How many nonces are reserved. No more than that were ever drawn for the key of this database.
    pub nonces_reserved: u64,
    /// The number of the last commit.
    pub storage_commit_sequence: u64,
    /// The hash of the header.
    pub database_header_hash: StorageDigest,
    /// The hash of the sealed [`StateMeta`].
    pub state_meta_record_id: StorageDigest,
}

impl NonceReservationTbs {
    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        if self.nonces_reserved > MAX_NONCE_DRAWS {
            return Err(StorageError::InvalidEncoding);
        }
        let mut encoder =
            Encoder::with_capacity(NONCE_RESERVATION_TBS_BYTES, NONCE_RESERVATION_TBS_BYTES)?;
        encoder.put_u16(1)?;
        encoder.put_fixed(self.database_instance_id.as_bytes())?;
        encoder.put_u64(self.nonces_reserved)?;
        encoder.put_u64(self.storage_commit_sequence)?;
        encoder.put_fixed(self.database_header_hash.as_bytes())?;
        encoder.put_fixed(self.state_meta_record_id.as_bytes())?;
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
        })
    }
}

/// The control record of a database, with a proof that a relay with the guard key has written it.
pub struct NonceReservationState {
    tbs: NonceReservationTbs,
    authenticator: StorageAuthenticator,
}

impl NonceReservationState {
    /// Makes the proof.
    pub fn authenticate(
        tbs: NonceReservationTbs,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        let authenticator = authenticate_nonce_reservation(keys, &tbs.encode()?)?;
        Ok(Self { tbs, authenticator })
    }

    /// Reads a control record and checks its proof.
    pub fn decode_and_verify(
        encoded: &[u8],
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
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

    /// Writes the control record with its proof.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(NONCE_RESERVATION_BYTES, NONCE_RESERVATION_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.authenticator.expose_for_storage())?;
        Ok(encoder.finish())
    }

    /// Returns the hash by which the guard names the record.
    pub fn complete_hash(&self) -> Result<StorageDigest, StorageError> {
        nonce_reservation_hash(&self.encode()?).map_err(StorageError::from)
    }

    /// Returns the content.
    #[must_use]
    pub const fn tbs(&self) -> &NonceReservationTbs {
        &self.tbs
    }
}

/// What the guard says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollbackGuardTbs {
    /// The network, as in the header.
    pub network_id: NetworkId,
    /// The relay, as in the header.
    pub server_id: ServerId,
    /// The database, as in the header.
    pub database_instance_id: DatabaseId,
    /// The number of the key, as in the header.
    pub storage_key_generation: u32,
    /// The version of the format, as in the header.
    pub schema_generation: u64,
    /// The last restore, as in the header.
    pub recovery_epoch: RecoveryEpoch,
    /// The number of the last commit at the step that the guard names.
    pub storage_commit_sequence: u64,
    /// How many nonces were reserved at this step.
    pub nonces_reserved: u64,
    /// The hash of the control record of this step.
    pub nonce_reservation_state_hash: StorageDigest,
}

impl RollbackGuardTbs {
    /// Names the step at which the database with this header and this control record is.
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
            nonces_reserved: reservation.tbs().nonces_reserved,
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
        encoder.put_u64(self.nonces_reserved)?;
        encoder.put_fixed(self.nonce_reservation_state_hash.as_bytes())?;
        Ok(encoder.finish())
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        if decoder.take(GUARD_MAGIC.len())? != GUARD_MAGIC || decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        Ok(Self {
            network_id: NetworkId::from_bytes(decoder.array()?),
            server_id: ServerId::from_bytes(decoder.array()?),
            database_instance_id: DatabaseId::from_bytes(decoder.array()?),
            storage_key_generation: decoder.u32()?,
            schema_generation: decoder.u64()?,
            recovery_epoch: RecoveryEpoch::from_bytes(decoder.array()?),
            storage_commit_sequence: decoder.u64()?,
            nonces_reserved: decoder.u64()?,
            nonce_reservation_state_hash: StorageDigest::from_bytes(decoder.array()?),
        })
    }
}

/// The guard, with a proof that a relay with the guard key has written it.
pub struct RollbackGuard {
    tbs: RollbackGuardTbs,
    authenticator: StorageAuthenticator,
}

impl RollbackGuard {
    /// Reads a guard before the database is open. It says itself which database it belongs to.
    pub(crate) fn decode_with_root(
        encoded: &[u8],
        root: &RollbackGuardRootKey,
    ) -> Result<Self, StorageError> {
        let tbs = RollbackGuardTbs::decode(&mut Decoder::new(encoded))?;
        let context =
            StorageIntegrityContext::new(tbs.network_id, tbs.server_id, tbs.database_instance_id);
        let keys = derive_storage_integrity_keys(root, context)?;
        Self::decode_and_verify(encoded, &keys)
    }

    /// Makes the proof.
    pub fn authenticate(
        tbs: RollbackGuardTbs,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        let authenticator = authenticate_rollback_guard(keys, &tbs.encode()?)?;
        Ok(Self { tbs, authenticator })
    }

    /// Reads a guard and checks its proof.
    pub fn decode_and_verify(
        encoded: &[u8],
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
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

    /// Writes the guard with its proof.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(ROLLBACK_GUARD_BYTES, ROLLBACK_GUARD_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.authenticator.expose_for_storage())?;
        Ok(encoder.finish())
    }

    /// Returns what the guard says.
    #[must_use]
    pub const fn tbs(&self) -> &RollbackGuardTbs {
        &self.tbs
    }
}

/// The counters of a database, and the ends of its integrity ledger.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateMetaTbs {
    /// The number of the last commit.
    pub storage_commit_sequence: u64,
    /// The number of the last manifest.
    pub manifest_sequence: u64,
    /// How often the state of the relay has changed.
    pub state_generation: u64,
    /// The bytes of all rows but those of bulk tables.
    pub logical_database_bytes: u64,
    /// The bytes of all rows of bulk tables.
    pub bulk_database_bytes: u64,
    /// The length that a backup would have.
    pub backup_stream_bytes: u64,
    /// The number of the last manifest that the checkpoint covers.
    pub checkpoint_manifest_sequence: u64,
    /// The hash of the last manifest.
    pub latest_manifest_hash: StorageDigest,
    /// The hash of the checkpoint.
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
        Ok(Self {
            storage_commit_sequence: decoder.u64()?,
            manifest_sequence: decoder.u64()?,
            state_generation: decoder.u64()?,
            logical_database_bytes: decoder.u64()?,
            bulk_database_bytes: decoder.u64()?,
            backup_stream_bytes: decoder.u64()?,
            checkpoint_manifest_sequence: decoder.u64()?,
            latest_manifest_hash: StorageDigest::from_bytes(decoder.array()?),
            checkpoint_hash: StorageDigest::from_bytes(decoder.array()?),
        })
    }
}

/// The counters with a proof that a relay with the guard key has written them.
pub struct StateMeta {
    tbs: StateMetaTbs,
    authenticator: StorageAuthenticator,
}

impl StateMeta {
    /// Makes the proof.
    pub fn authenticate(
        tbs: StateMetaTbs,
        database_header_hash: StorageDigest,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
        let authenticator = authenticate_state_meta(keys, database_header_hash, &tbs.encode()?)?;
        Ok(Self { tbs, authenticator })
    }

    /// Reads the counters and checks their proof.
    pub fn decode_and_verify(
        encoded: &[u8],
        database_header_hash: StorageDigest,
        keys: &StorageIntegrityKeys,
    ) -> Result<Self, StorageError> {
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

    /// Writes the counters with their proof.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(STATE_META_BYTES, STATE_META_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.authenticator.expose_for_storage())?;
        Ok(encoder.finish())
    }

    /// Returns the counters.
    #[must_use]
    pub const fn tbs(&self) -> &StateMetaTbs {
        &self.tbs
    }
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
