//! Making a database: its first rows in one transaction, and then its first guard.

use agenc_relay_crypto::{
    RollbackGuardRootKey, StorageDigest, StorageMasterKey, TrackedStateHasher,
};
use zeroize::Zeroizing;

use crate::bounded::OperationAllowance;
use crate::construction::{STORAGE_CONSTRUCTION_KEY, StorageConstruction};
use crate::engine::{StorageEngineLimits, draw_nonces_with_faults};
use crate::integrity::tracked_row_hash;
use crate::mutation::StoredBytes;
use crate::redb_store::{META_ROWS_CHARGE, RedbCommitFailure, RedbStore, RedbWrite};
use crate::{
    BACKUP_FIXED_STREAM_BYTES, DatabaseHeader, DatabaseHeaderTbs, IntegrityCheckpoint,
    IntegrityCheckpointTbs, KEY_CHECK_STORED_KEY, MIN_SEALED_RECORD_BYTES, NonceReservationState,
    NonceReservationTbs, RollbackGuard, RollbackGuardTbs, STATE_META_BYTES, STATE_META_STORED_KEY,
    StateDirectory, StateMeta, StateMetaTbs, StorageError, StorageSealContext, StoredKey, TableId,
};

/// A row that a new database has from the beginning.
pub struct InitialStorageRecord {
    table: TableId,
    key: StoredKey,
    record_schema: u32,
    plaintext: Zeroizing<Vec<u8>>,
}

impl InitialStorageRecord {
    /// Takes a row of a tracked table.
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

/// What a new database needs.
pub struct StorageInitializationConfig {
    /// The directory for it, without a guard and without a database.
    pub state_directory: StateDirectory,
    /// What tells the database from every other one.
    pub header_tbs: DatabaseHeaderTbs,
    /// The key for its rows.
    pub storage_master_key: StorageMasterKey,
    /// The key for its guard.
    pub rollback_guard_root_key: RollbackGuardRootKey,
    /// Its first rows. One of them says which key the login index uses.
    pub initial_records: Vec<InitialStorageRecord>,
    /// The number with which the count of its states begins.
    pub state_generation: u64,
    /// How large it may become, and what stays free on the disk.
    pub limits: StorageEngineLimits,
}

/// Makes the database of a new relay. After an error nobody can use what is in the directory.
pub fn initialize_storage(config: StorageInitializationConfig) -> Result<(), StorageError> {
    let count = |table| {
        config
            .initial_records
            .iter()
            .filter(|record| record.table == table)
            .count()
    };
    if count(TableId::LoginIndexKeyState) != 1 || count(TableId::StorageConstruction) != 0 {
        return Err(StorageError::InvalidEncoding);
    }
    initialize(config)
}

/// Makes the database that a restore fills. It holds nothing but the mark of the restore.
/// The count of its states goes on where the backup ends, because the kept messages have numbers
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
    initialize(StorageInitializationConfig {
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
    })
}

/// A sealed row of the new database.
struct SealedRow {
    table: TableId,
    key: StoredKey,
    id: StorageDigest,
    record: Vec<u8>,
}

fn initialize(mut config: StorageInitializationConfig) -> Result<(), StorageError> {
    let limits = config.limits.validate()?;
    order_initial_records(&mut config.initial_records)?;
    let directory = &config.state_directory;
    let faults = directory.faults();
    directory.require_absent_guard()?;
    directory.capacity(&limits)?.require_growth()?;
    let mut allowance =
        OperationAllowance::new(directory.block_size())?.capped(faults.growth_cap());
    let store = RedbStore::open_with_faults(
        directory.create_database_file()?,
        limits.redb_cache_bytes,
        faults.clone(),
    )?;

    // Besides the first rows there are the key check, the checkpoint and the counters.
    let seals = u32::try_from(config.initial_records.len())
        .ok()
        .and_then(|rows| rows.checked_add(3))
        .ok_or(StorageError::LimitExceeded)?;
    let mut nonces = draw_nonces_with_faults(seals, &faults)?.into_iter();
    let context = StorageSealContext::new(
        &config.storage_master_key,
        config.header_tbs.binding(),
        config.header_tbs.storage_key_generation,
    )?;
    let mut seal = |table, key: &[u8], plaintext: &[u8]| -> Result<SealedRow, StorageError> {
        let key = StoredKey::new(key.to_vec())?;
        let nonce = nonces.next().ok_or(StorageError::InvalidEncoding)?;
        let sealed = context.seal(table, 1, nonce, &key, plaintext)?;
        Ok(SealedRow {
            table,
            key,
            id: sealed.record_id()?,
            record: sealed.encode()?,
        })
    };

    let key_check = seal(
        TableId::KeyCheck,
        KEY_CHECK_STORED_KEY,
        config.header_tbs.key_check_plaintext()?.as_bytes(),
    )?;
    let header = DatabaseHeader::new(config.header_tbs, key_check.id);
    let integrity_keys = header
        .tbs()
        .integrity_keys(&config.rollback_guard_root_key)?;

    let mut rows = vec![key_check];
    let mut tracked = TrackedStateHasher::new();
    for record in &config.initial_records {
        let row = seal(record.table, record.key.as_bytes(), &record.plaintext)?;
        tracked.update(tracked_row_hash(row.table, &row.key, 1, row.id)?)?;
        rows.push(row);
    }
    let (tracked_record_count, tracked_state_digest) = tracked.finalize();
    let nothing_before = StorageDigest::from_bytes([0; 32]);
    let checkpoint = IntegrityCheckpoint::new(IntegrityCheckpointTbs {
        database_instance_id: header.tbs().database_instance_id,
        cut_storage_commit_sequence: 0,
        cut_manifest_sequence: 0,
        cut_state_generation: config.state_generation,
        cut_manifest_hash: nothing_before,
        tracked_record_count,
        tracked_state_digest,
        previous_checkpoint_hash: nothing_before,
        installation_storage_commit_sequence: 0,
        installation_manifest_sequence: 0,
    })?;
    rows.push(seal(
        TableId::IntegrityCheckpoint,
        &0_u64.to_be_bytes(),
        &checkpoint.encode()?,
    )?);

    let stored = stored_bytes(&rows)?;
    if stored.database > limits.database_max_bytes || stored.backup > limits.backup_max_bytes {
        return Err(StorageError::LimitExceeded);
    }
    let state_meta = StateMeta::authenticate(
        StateMetaTbs {
            storage_commit_sequence: 0,
            manifest_sequence: 0,
            state_generation: config.state_generation,
            logical_database_bytes: stored.database,
            bulk_database_bytes: 0,
            backup_stream_bytes: stored.backup,
            checkpoint_manifest_sequence: 0,
            latest_manifest_hash: nothing_before,
            checkpoint_hash: checkpoint.checkpoint_hash(),
        },
        header.complete_hash()?,
        &integrity_keys,
    )?;
    let state_meta = seal(
        TableId::StateMeta,
        STATE_META_STORED_KEY,
        &state_meta.encode()?,
    )?;
    let reservation = NonceReservationState::authenticate(
        NonceReservationTbs {
            database_instance_id: header.tbs().database_instance_id,
            nonces_reserved: u64::from(seals),
            storage_commit_sequence: 0,
            database_header_hash: header.complete_hash()?,
            state_meta_record_id: state_meta.id,
        },
        &integrity_keys,
    )?;
    rows.push(state_meta);
    let guard = RollbackGuard::authenticate(
        RollbackGuardTbs::new(&header, &reservation)?,
        &integrity_keys,
    )?;

    let writes = rows
        .iter()
        .map(|row| RedbWrite {
            table: row.table,
            key: row.key.as_bytes(),
            value: Some(&row.record),
        })
        .collect::<Vec<_>>();
    let charged = store
        .initialize_database(
            &header.encode()?,
            &reservation.encode()?,
            &writes,
            allowance.allowance(),
        )
        .map_err(|failure| match failure {
            RedbCommitFailure::Rejected(error) => error,
            RedbCommitFailure::Indeterminate => StorageError::DatabaseRejected,
        })?;
    directory.install_initial_guard(&guard.encode()?)?;
    if allowance.charge(charged).is_ok() {
        store.persist_for_close(allowance.allowance());
    }
    Ok(())
}

/// What the database and a backup of it come to with these rows and the counters, which are not
/// sealed yet, because they name these bytes.
fn stored_bytes(rows: &[SealedRow]) -> Result<StoredBytes, StorageError> {
    let state_meta = StoredBytes::of_row(
        STATE_META_STORED_KEY.len(),
        STATE_META_BYTES + MIN_SEALED_RECORD_BYTES,
    )?;
    let without_rows = StoredBytes {
        database: META_ROWS_CHARGE,
        backup: BACKUP_FIXED_STREAM_BYTES,
    };
    rows.iter()
        .try_fold(without_rows.plus(state_meta)?, |sum, row| {
            sum.plus(StoredBytes::of_row(
                row.key.as_bytes().len(),
                row.record.len(),
            )?)
        })
}

/// Checks the first rows and brings them into the order in which they are hashed.
fn order_initial_records(records: &mut [InitialStorageRecord]) -> Result<(), StorageError> {
    let place = |record: &InitialStorageRecord| (record.table, record.key.as_bytes().to_vec());
    records.sort_by_key(place);
    for record in &*records {
        crate::validate_record_plaintext(
            record.table,
            &record.key,
            record.record_schema,
            &record.plaintext,
        )?;
    }
    if records.is_sorted_by(|one, next| place(one) < place(next)) {
        Ok(())
    } else {
        Err(StorageError::InvalidEncoding)
    }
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
    fn a_first_row_lies_in_a_tracked_table_has_a_schema_and_can_be_sealed()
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
}
