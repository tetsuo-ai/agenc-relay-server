//! The database of a stopped node, opened with the node's own keys.

use agenc_relay_crypto::{LoginIndexKey, RollbackGuardRootKey, StorageMasterKey};
use agenc_relay_runtime::state_core::durable::KeyDeriver;
use agenc_relay_storage::{
    MAX_RANGE_READ_BYTES, MAX_STORED_KEY_BYTES, PersistentRecordValue, ReadPlan, ReadResult,
    RecoveredStorageState, SealedRecord, StateDirectory, StorageOpenConfig, StorageOwner,
    StoredKey, TableId,
};

use super::{NodeFixture, TestResult, engine_limits};

/// The most rows of one table a test reads.
const TABLE_ROWS: u16 = 4_096;

pub(crate) struct NodeDatabase {
    pub(crate) owner: StorageOwner,
    keys: KeyDeriver,
}

impl NodeDatabase {
    /// Opens the database with the keys the node's configuration names.
    pub(crate) fn open(fixture: &NodeFixture) -> TestResult<Self> {
        Self::open_with_login_keys(
            fixture,
            fixture.configured_key("login_index_key_file")?,
            None,
        )
    }

    /// Opens the database with the given login-index keys instead of the
    /// configured one.
    pub(crate) fn open_with_login_keys(
        fixture: &NodeFixture,
        current: [u8; 32],
        previous: Option<[u8; 32]>,
    ) -> TestResult<Self> {
        let master = fixture.configured_key("master_key_file")?;
        let owner = StorageOwner::start(StorageOpenConfig {
            expected_network_id: fixture.network_id,
            expected_server_id: fixture.server_id,
            state_directory: StateDirectory::open(&fixture.config_path_value("state_dir")?)?,
            storage_master_key: StorageMasterKey::from_bytes(master),
            rollback_guard_root_key: RollbackGuardRootKey::from_bytes(
                fixture.configured_key("rollback_guard_key_file")?,
            ),
            login_index_key: LoginIndexKey::from_bytes(current),
            previous_login_index_key: previous.map(LoginIndexKey::from_bytes),
            limits: engine_limits(),
        })?;
        let recovered = owner.recovered_state();
        let keys = KeyDeriver::new(
            StorageMasterKey::from_bytes(master),
            recovered.database_binding(),
            recovered.storage_key_generation(),
        )?;
        Ok(Self { owner, keys })
    }

    pub(crate) fn state(&self) -> &RecoveredStorageState {
        self.owner.recovered_state()
    }

    /// The opened record under exactly `key`.
    pub(crate) fn row(&self, table: TableId, key: &StoredKey) -> TestResult<Option<Vec<u8>>> {
        let mut rows = self.read(ReadPlan::exact(table, key.clone()))?;
        assert!(rows.len() <= 1);
        Ok(rows.pop().map(|(_, plaintext)| plaintext))
    }

    /// Every opened record of `table`, in key order.
    pub(crate) fn rows(&self, table: TableId) -> TestResult<Vec<(Vec<u8>, Vec<u8>)>> {
        let rows = self.read(ReadPlan::range(
            table,
            StoredKey::new(vec![0])?,
            StoredKey::new(vec![255; MAX_STORED_KEY_BYTES])?,
            TABLE_ROWS,
            MAX_RANGE_READ_BYTES,
        )?)?;
        assert_eq!(rows.len() as u64, self.state().table_record_count(table));
        Ok(rows)
    }

    /// Every record of `table`, decoded.
    pub(crate) fn values(
        &self,
        table: TableId,
    ) -> TestResult<Vec<(Vec<u8>, PersistentRecordValue)>> {
        self.rows(table)?
            .into_iter()
            .map(|(key, plaintext)| Ok((key, PersistentRecordValue::decode(table, &plaintext)?)))
            .collect()
    }

    fn read(&self, plan: ReadPlan) -> TestResult<Vec<(Vec<u8>, Vec<u8>)>> {
        let ReadResult {
            records, truncated, ..
        } = self.owner.port().try_read(plan)?.wait()?;
        assert!(!truncated, "a table holds more rows than a test reads");
        records
            .into_iter()
            .map(|record| {
                let sealed = SealedRecord::decode(&record.sealed_record)?;
                let opened = self.keys.open(record.table, &record.key, &sealed)?;
                Ok((
                    record.key.as_bytes().to_vec(),
                    opened.expose_for_storage_codec().to_vec(),
                ))
            })
            .collect()
    }

    pub(crate) fn close(self) -> TestResult {
        self.owner.shutdown()?;
        Ok(())
    }
}
