//! Creation of a database: one transaction, then the first rollback guard.

use agenc_relay_crypto::{
    DatabaseBinding, RollbackGuardRootKey, StorageDigest, StorageIntegrityContext,
    StorageMasterKey, derive_storage_integrity_keys,
};
use zeroize::Zeroizing;

use crate::bounded::OperationAllowance;
use crate::construction::{STORAGE_CONSTRUCTION_KEY, StorageConstruction};
use crate::engine::{StorageEngineLimits, draw_nonces_with_faults};
use crate::integrity::TrackedRecord;
use crate::redb_store::{RedbCommitFailure, RedbStore, RedbWrite};
use crate::{
    BACKUP_FIXED_STREAM_BYTES, DatabaseHeader, DatabaseHeaderTbs, IntegrityCheckpoint,
    IntegrityCheckpointTbs, NonceReservationState, NonceReservationTbs, RollbackGuard,
    RollbackGuardTbs, SealedRecord, StateDirectory, StateMeta, StateMetaTbs, StorageError,
    StorageSealContext, StoredKey, TableId, compute_tracked_state_digest, logical_meta_charge,
    logical_record_charge,
};

const KEY_CHECK_KEY: &[u8] = b"agenc-chat/key-check/v1";
const STATE_META_KEY: &[u8] = b"agenc-chat/state-meta/v1";

/// One small integrity-tracked record included at sequence zero.
pub struct InitialStorageRecord {
    table: TableId,
    key: StoredKey,
    record_schema: u32,
    plaintext: Zeroizing<Vec<u8>>,
}

impl InitialStorageRecord {
    /// Validates one initial tracked record and owns its plaintext.
    pub fn new(
        table: TableId,
        key: StoredKey,
        record_schema: u32,
        plaintext: Vec<u8>,
    ) -> Result<Self, StorageError> {
        if !table.is_integrity_tracked()
            || record_schema == 0
            || plaintext.len() > agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES
        {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            table,
            key,
            record_schema,
            plaintext: Zeroizing::new(plaintext),
        })
    }
}

/// Complete secret-bearing inputs for one empty-file initialization.
pub struct StorageInitializationConfig {
    /// Empty validated state directory and lifetime writer lock.
    pub state_directory: StateDirectory,
    /// Complete target header identity before its key-check ID is known.
    pub header_tbs: DatabaseHeaderTbs,
    /// Target storage master key.
    pub storage_master_key: StorageMasterKey,
    /// Independently provisioned target rollback-guard root.
    pub rollback_guard_root_key: RollbackGuardRootKey,
    /// Small initial tracked record set with exactly one login-index key state.
    pub initial_records: Vec<InitialStorageRecord>,
    /// Initial logical state generation.
    pub state_generation: u64,
    /// Storage and filesystem limits.
    pub limits: StorageEngineLimits,
}

/// Certain completion or an outcome requiring staging-directory reconciliation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageInitializationOutcome {
    /// Database and first committed guard are durable.
    Complete {
        /// Hash of the installed initial guard.
        rollback_guard_hash: StorageDigest,
        /// Exact initial logical database charge.
        logical_database_bytes: u64,
        /// Exact initial signed-backup stream length.
        backup_stream_bytes: u64,
    },
    /// A durable boundary may have been crossed; do not reuse this directory blindly.
    Indeterminate,
}

/// Creates the database of a new server in one transaction and then installs its first guard.
pub fn initialize_storage(
    config: StorageInitializationConfig,
) -> Result<StorageInitializationOutcome, StorageError> {
    let count = |table| {
        config
            .initial_records
            .iter()
            .filter(|record| record.table == table)
            .count()
    };
    if (
        count(TableId::LoginIndexKeyState),
        count(TableId::StorageConstruction),
    ) != (1, 0)
    {
        return Err(StorageError::InvalidEncoding);
    }
    initialize(config)
}

/// Creates the database that a restore fills. It holds nothing but the marker of the restore.
/// The generation of its state is the one of the backup, because the kept messages have numbers
/// of this count, and new ones have to come behind them.
pub(crate) fn initialize_restore_target(
    state_directory: StateDirectory,
    header_tbs: DatabaseHeaderTbs,
    storage_master_key: StorageMasterKey,
    rollback_guard_root_key: RollbackGuardRootKey,
    marker: &StorageConstruction,
    state_generation: u64,
    limits: StorageEngineLimits,
) -> Result<(), StorageError> {
    let outcome = initialize(StorageInitializationConfig {
        state_directory,
        header_tbs,
        storage_master_key,
        rollback_guard_root_key,
        initial_records: vec![InitialStorageRecord::new(
            TableId::StorageConstruction,
            StoredKey::new(STORAGE_CONSTRUCTION_KEY.to_vec())?,
            1,
            marker.encode()?,
        )?],
        state_generation,
        limits,
    })?;
    match outcome {
        StorageInitializationOutcome::Complete { .. } => Ok(()),
        StorageInitializationOutcome::Indeterminate => Err(StorageError::Unavailable),
    }
}

fn initialize(
    mut config: StorageInitializationConfig,
) -> Result<StorageInitializationOutcome, StorageError> {
    if config.header_tbs.schema_generation != crate::SCHEMA_GENERATION {
        return Err(StorageError::UnsupportedVersion);
    }
    let limits = config.limits.validate()?;
    order_initial_records(&mut config.initial_records)?;
    config.state_directory.require_absent_guard()?;
    let _capacity = config
        .state_directory
        .admit_transaction(limits.fixed_reserve_bytes, limits.reserve_percent)?;
    // One allowance spans the initializing transaction, the first guard and the close.
    let mut allowance = OperationAllowance::new(config.state_directory.block_size(), 1)?
        .capped(config.state_directory.faults().growth_cap());
    let file = config.state_directory.create_database_file()?;
    if file.metadata().map_err(crate::filesystem_rejected)?.len() != 0 {
        return Err(StorageError::StaleState);
    }
    let store = RedbStore::open_with_faults(
        file,
        limits.redb_cache_bytes,
        config.state_directory.faults(),
    )?;
    let binding = DatabaseBinding::new(
        config.header_tbs.network_id,
        config.header_tbs.server_id,
        config.header_tbs.server_incarnation,
        config.header_tbs.database_instance_id,
    );
    let seal_count = config
        .initial_records
        .len()
        .checked_add(3)
        .ok_or(StorageError::Overflow)?;
    let seal_count_u32 = u32::try_from(seal_count).map_err(|_| StorageError::LimitExceeded)?;
    let mut nonces =
        draw_nonces_with_faults(seal_count_u32, &config.state_directory.faults())?.into_iter();
    let mut next_nonce = || nonces.next().ok_or(StorageError::InvalidEncoding);
    let seal_context = StorageSealContext::new(
        &config.storage_master_key,
        binding,
        config.header_tbs.storage_key_generation,
    )?;
    let key_check_key = StoredKey::new(KEY_CHECK_KEY.to_vec())?;
    let key_check_record = seal_context
        .seal(
            TableId::KeyCheck,
            1,
            next_nonce()?,
            &key_check_key,
            config.header_tbs.key_check_plaintext()?.as_bytes(),
        )?
        .encode()?;
    let header = DatabaseHeader::new(
        config.header_tbs,
        SealedRecord::decode(&key_check_record)?.record_id()?,
    );
    let integrity_keys = derive_storage_integrity_keys(
        &config.rollback_guard_root_key,
        StorageIntegrityContext::new(
            header.tbs().network_id,
            header.tbs().server_id,
            header.tbs().database_instance_id,
        ),
    )?;
    let mut prepared = Vec::new();
    prepared
        .try_reserve_exact(config.initial_records.len())
        .map_err(|_| StorageError::AllocationFailed)?;
    for record in &config.initial_records {
        let sealed = seal_context
            .seal(
                record.table,
                record.record_schema,
                next_nonce()?,
                &record.key,
                &record.plaintext,
            )?
            .encode()?;
        prepared.push(PreparedInitialRecord {
            table: record.table,
            key: StoredKey::new(record.key.as_bytes().to_vec())?,
            record_schema: record.record_schema,
            sealed_record_id: SealedRecord::decode(&sealed)?.record_id()?,
            sealed,
        });
    }
    let mut tracked = prepared
        .iter()
        .map(|record| TrackedRecord {
            table: record.table,
            stored_key: &record.key,
            record_schema: record.record_schema,
            sealed_record_id: record.sealed_record_id,
        })
        .collect::<Vec<_>>();
    let tracked_state_digest = compute_tracked_state_digest(&mut tracked)?;
    let zero = StorageDigest::from_bytes([0_u8; 32]);
    let checkpoint = IntegrityCheckpoint::new(IntegrityCheckpointTbs {
        database_instance_id: header.tbs().database_instance_id,
        cut_storage_commit_sequence: 0,
        cut_manifest_sequence: 0,
        cut_state_generation: config.state_generation,
        cut_manifest_hash: zero,
        tracked_record_count: u64::try_from(prepared.len()).map_err(|_| StorageError::Overflow)?,
        tracked_state_digest,
        previous_checkpoint_hash: zero,
        installation_storage_commit_sequence: 0,
        installation_manifest_sequence: 0,
    })?;
    let checkpoint_key = StoredKey::new(0_u64.to_be_bytes().to_vec())?;
    let checkpoint_record = seal_context
        .seal(
            TableId::IntegrityCheckpoint,
            1,
            next_nonce()?,
            &checkpoint_key,
            &checkpoint.encode()?,
        )?
        .encode()?;
    let predicted_state_meta_record_bytes = crate::STATE_META_BYTES
        .checked_add(crate::MIN_SEALED_RECORD_BYTES)
        .ok_or(StorageError::Overflow)?;
    let mut logical_bytes =
        logical_meta_charge(HEADER_META_KEY_BYTES, crate::DATABASE_HEADER_BYTES)?
            .checked_add(logical_meta_charge(
                RESERVATION_META_KEY_BYTES,
                crate::NONCE_RESERVATION_BYTES,
            )?)
            .ok_or(StorageError::Overflow)?;
    let mut backup_bytes = BACKUP_FIXED_STREAM_BYTES;
    add_record_charge(
        &mut logical_bytes,
        &mut backup_bytes,
        key_check_key.as_bytes().len(),
        key_check_record.len(),
    )?;
    for record in &prepared {
        add_record_charge(
            &mut logical_bytes,
            &mut backup_bytes,
            record.key.as_bytes().len(),
            record.sealed.len(),
        )?;
    }
    add_record_charge(
        &mut logical_bytes,
        &mut backup_bytes,
        checkpoint_key.as_bytes().len(),
        checkpoint_record.len(),
    )?;
    add_record_charge(
        &mut logical_bytes,
        &mut backup_bytes,
        STATE_META_KEY.len(),
        predicted_state_meta_record_bytes,
    )?;
    if (
        logical_bytes > limits.database_max_bytes,
        backup_bytes > limits.backup_max_bytes,
    ) != (false, false)
    {
        return Err(StorageError::LimitExceeded);
    }
    let state_meta = StateMeta::authenticate(
        StateMetaTbs {
            storage_commit_sequence: 0,
            manifest_sequence: 0,
            state_generation: config.state_generation,
            logical_database_bytes: logical_bytes,
            bulk_database_bytes: 0,
            backup_stream_bytes: backup_bytes,
            checkpoint_manifest_sequence: 0,
            latest_manifest_hash: zero,
            checkpoint_hash: checkpoint.checkpoint_hash(),
        },
        header.complete_hash()?,
        &integrity_keys,
    )?;
    let state_meta_key = StoredKey::new(STATE_META_KEY.to_vec())?;
    let state_meta_record = seal_context
        .seal(
            TableId::StateMeta,
            1,
            next_nonce()?,
            &state_meta_key,
            &state_meta.encode()?,
        )?
        .encode()?;
    if state_meta_record.len() != predicted_state_meta_record_bytes {
        return Err(StorageError::InvalidEncoding);
    }
    let state_meta_record_id = SealedRecord::decode(&state_meta_record)?.record_id()?;
    let reservation = NonceReservationState::authenticate(
        NonceReservationTbs {
            database_instance_id: header.tbs().database_instance_id,
            nonces_reserved: u64::from(seal_count_u32),
            storage_commit_sequence: 0,
            database_header_hash: header.complete_hash()?,
            state_meta_record_id,
            previous_guard_hash: zero,
        },
        &integrity_keys,
    )?;
    let guard = RollbackGuard::authenticate(
        RollbackGuardTbs::new(&header, &reservation)?,
        &integrity_keys,
    )?;
    let mut writes = prepared
        .iter()
        .map(|record| RedbWrite {
            table: record.table,
            key: record.key.as_bytes(),
            value: Some(record.sealed.as_slice()),
        })
        .collect::<Vec<_>>();
    writes.push(RedbWrite {
        table: TableId::KeyCheck,
        key: key_check_key.as_bytes(),
        value: Some(&key_check_record),
    });
    writes.push(RedbWrite {
        table: TableId::IntegrityCheckpoint,
        key: checkpoint_key.as_bytes(),
        value: Some(&checkpoint_record),
    });
    writes.push(RedbWrite {
        table: TableId::StateMeta,
        key: state_meta_key.as_bytes(),
        value: Some(&state_meta_record),
    });
    let charged = match store.initialize_database(
        &header.encode()?,
        &reservation.encode()?,
        &writes,
        allowance.allowance(),
    ) {
        Ok(charged) => charged,
        Err(RedbCommitFailure::Rejected(error)) => return Err(error),
        Err(RedbCommitFailure::Indeterminate) => {
            return Ok(StorageInitializationOutcome::Indeterminate);
        }
    };
    let guard_bytes = guard.encode()?;
    if config
        .state_directory
        .install_initial_guard(&guard_bytes)
        .is_err()
    {
        return Ok(StorageInitializationOutcome::Indeterminate);
    }
    // The database is complete and its guard published; the close persists the allocator
    // state within what remains of the allowance, and a refusal or failure here leaves that
    // persistence to the next open's repair, which changes nothing the guard names.
    if allowance.charge(charged).is_ok() {
        let _closed = store.persist_for_close(allowance.allowance());
    }
    Ok(StorageInitializationOutcome::Complete {
        rollback_guard_hash: guard.complete_hash()?,
        logical_database_bytes: logical_bytes,
        backup_stream_bytes: backup_bytes,
    })
}

const HEADER_META_KEY_BYTES: usize = b"header/v1".len();
const RESERVATION_META_KEY_BYTES: usize = b"nonce-reservation/v1".len();

struct PreparedInitialRecord {
    table: TableId,
    key: StoredKey,
    record_schema: u32,
    sealed_record_id: StorageDigest,
    sealed: Vec<u8>,
}

/// Validates the initial records and brings them into the order of their identities.
fn order_initial_records(records: &mut [InitialStorageRecord]) -> Result<(), StorageError> {
    records.sort_by(|left, right| {
        (left.table, left.key.as_bytes()).cmp(&(right.table, right.key.as_bytes()))
    });
    let mut previous = None;
    for record in records {
        crate::validate_record_plaintext(
            record.table,
            &record.key,
            record.record_schema,
            &record.plaintext,
        )?;
        let identity = (record.table, record.key.as_bytes());
        if previous == Some(identity) {
            return Err(StorageError::InvalidEncoding);
        }
        previous = Some(identity);
    }
    Ok(())
}

fn add_record_charge(
    logical: &mut u64,
    backup: &mut u64,
    key_bytes: usize,
    value_bytes: usize,
) -> Result<(), StorageError> {
    let charge = logical_record_charge(key_bytes, value_bytes)?;
    *logical = logical.checked_add(charge).ok_or(StorageError::Overflow)?;
    *backup = backup
        .checked_add(charge.checked_add(8).ok_or(StorageError::Overflow)?)
        .ok_or(StorageError::Overflow)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::LoginIndexKey;
    use agenc_relay_types::NetworkId;

    use super::*;
    use crate::LoginIndexKeyState;

    fn login_key_state_record(byte: u8) -> Result<InitialStorageRecord, StorageError> {
        let network = NetworkId::from_bytes([1; 32]);
        let key = LoginIndexKey::from_bytes([byte; 32]);
        let state = LoginIndexKeyState::stable(1, key.key_id(network))?;
        InitialStorageRecord::new(
            TableId::LoginIndexKeyState,
            StoredKey::new(crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            1,
            state.encode()?,
        )
    }

    #[test]
    fn initial_record_rejects_untracked_zero_schema_and_oversized_plaintext()
    -> Result<(), StorageError> {
        assert!(matches!(
            InitialStorageRecord::new(TableId::KeyCheck, StoredKey::new(vec![1])?, 1, vec![1],),
            Err(StorageError::InvalidEncoding)
        ));
        assert!(matches!(
            InitialStorageRecord::new(TableId::Account, StoredKey::new(vec![1])?, 0, vec![1],),
            Err(StorageError::InvalidEncoding)
        ));
        assert!(matches!(
            InitialStorageRecord::new(
                TableId::Account,
                StoredKey::new(vec![1])?,
                1,
                vec![0; agenc_relay_crypto::MAX_STORAGE_PLAINTEXT_BYTES + 1],
            ),
            Err(StorageError::InvalidEncoding)
        ));
        Ok(())
    }

    #[test]
    fn two_initial_records_with_one_identity_are_refused() -> Result<(), StorageError> {
        order_initial_records(&mut [login_key_state_record(1)?])?;
        assert_eq!(
            order_initial_records(&mut [login_key_state_record(2)?, login_key_state_record(3)?]),
            Err(StorageError::InvalidEncoding)
        );
        Ok(())
    }

    #[test]
    fn record_charges_are_added_and_reject_overflow() -> Result<(), StorageError> {
        let mut logical = 0;
        let mut backup = 0;
        add_record_charge(&mut logical, &mut backup, 1, crate::MIN_SEALED_RECORD_BYTES)?;
        assert!(logical > 0 && backup > logical);

        let mut logical = u64::MAX;
        let mut backup = 0;
        assert_eq!(
            add_record_charge(&mut logical, &mut backup, 1, crate::MIN_SEALED_RECORD_BYTES,),
            Err(StorageError::Overflow)
        );
        let mut logical = 0;
        let mut backup = u64::MAX;
        assert_eq!(
            add_record_charge(&mut logical, &mut backup, 1, crate::MIN_SEALED_RECORD_BYTES,),
            Err(StorageError::Overflow)
        );
        Ok(())
    }
}
