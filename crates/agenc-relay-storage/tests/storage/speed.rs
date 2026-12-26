//! How many batches the storage takes in a second.

use std::error::Error;
use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::time::Instant;

use agenc_relay_storage::{
    CommitOutcome, PersistentRecordValue, RecordMutation, StateDirectory, StorageAccountingLimits,
    StorageEngineLimits, StorageError, StorageMutationBatch, StorageMutationHead,
    StorageOpenConfig, StorageOwner, StoragePort, StoredKey, TableId,
};
use agenc_relay_types::TransactionId;

use crate::domain_records::live_body;
use crate::support::{TestDirectory, initialized_live_fixture, live_open_config, test_limits};

/// Batches of one measurement, and flushes of the one that goes before it.
const BATCHES: u32 = 2_000;

/// Opens sessions, and keeps what the next batch has to say about the database.
struct Sessions {
    port: StoragePort,
    row: Vec<u8>,
    opened: u32,
    head: StorageMutationHead,
    accounting: StorageAccountingLimits,
}

impl Sessions {
    /// Opens this many sessions with one batch.
    fn open(&mut self, count: u32) -> Result<(), Box<dyn Error>> {
        let mutations = (0..count).map(|_| {
            self.opened += 1;
            // Real sessions have random numbers, so their rows lie anywhere in the table.
            let number =
                u128::from(self.opened).wrapping_mul(0x9E37_79B9_7F4A_7C15_F39C_C060_5CED_C835);
            let key = StoredKey::new(number.to_be_bytes().to_vec())?;
            RecordMutation::put(TableId::Session, key, 1, None, self.row.clone())
        });
        let mutations = mutations.collect::<Result<_, StorageError>>()?;
        let batch = StorageMutationBatch::new(self.head, self.accounting, mutations, Vec::new())?;
        let CommitOutcome::Committed(receipt) = self.port.try_commit(batch)?.wait()? else {
            return Err("the batch is not stored".into());
        };
        self.head.expected_storage_commit_sequence = receipt.storage_commit_sequence;
        self.head.expected_state_generation = receipt.state_generation;
        self.accounting.current_logical_database_bytes = receipt.logical_database_bytes;
        self.accounting.current_backup_stream_bytes = receipt.backup_stream_bytes;
        Ok(())
    }

    fn measure(&mut self) -> Result<(), Box<dyn Error>> {
        let directory = TestDirectory::create()?;
        let file = File::create(directory.path().join("flushed"))?;
        let flushes = per_second(|| {
            file.write_all_at(&[1; 4_096], 0)?;
            Ok(file.sync_data()?)
        })?;
        let batches = per_second(|| self.open(1))?;
        println!(
            "{} sessions: {batches:.0} batches per second on a disk with {flushes:.0} flushes",
            self.opened
        );
        Ok(())
    }
}

fn per_second(mut work: impl FnMut() -> Result<(), Box<dyn Error>>) -> Result<f64, Box<dyn Error>> {
    let start = Instant::now();
    for _ in 0..BATCHES {
        work()?;
    }
    Ok(f64::from(BATCHES) / start.elapsed().as_secs_f64())
}

#[test]
#[ignore = "a measurement: run it alone, with a release build"]
fn batches_per_second_that_open_one_session_each() -> Result<(), Box<dyn Error>> {
    let fixture = initialized_live_fixture()?;
    let owner = StorageOwner::start(StorageOpenConfig {
        limits: StorageEngineLimits {
            redb_cache_bytes: 64 * 1_024 * 1_024,
            ..test_limits()
        },
        ..live_open_config(StateDirectory::open(fixture.directory.path())?)
    })?;
    let state = owner.recovered_state();
    let mut sessions = Sessions {
        port: owner.port(),
        row: PersistentRecordValue::new(
            TableId::Session,
            1,
            1,
            1,
            None,
            Vec::new(),
            live_body(TableId::Session, 1)?,
        )?
        .encode()?,
        opened: 0,
        head: StorageMutationHead {
            transaction_id: TransactionId::from_bytes([1; 16]),
            expected_storage_commit_sequence: state.storage_commit_sequence(),
            expected_state_generation: state.state_generation(),
            advances_state: true,
        },
        accounting: fixture.accounting(),
    };
    sessions.measure()?;
    while sessions.opened < 200_000 {
        sessions.open(10_000)?;
    }
    sessions.measure()?;
    drop(sessions);
    Ok(owner.shutdown()?)
}
