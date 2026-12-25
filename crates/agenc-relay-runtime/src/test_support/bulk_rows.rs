//! The larger rows of the encrypted chats, which a backup does not contain.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use agenc_relay_storage::{BulkWrite, ReadPlan, StoredKey, TableId};

use super::{StateCoreFixture, TestResult};
use crate::conversations::Update;
use crate::state_core::fanout::FanoutRequest;

/// The tables of these rows.
pub(crate) const BULK_TABLES: [TableId; 3] = [
    TableId::ConversationState,
    TableId::ConversationData,
    TableId::OneTimeKeyPackage,
];

impl StateCoreFixture {
    /// Writes one of the larger rows behind the back of the relay.
    pub(crate) async fn write_bulk_row(&mut self, row: BulkWrite) -> TestResult {
        let mut update = Update::default();
        update.put_row(row);
        let context = self.context_mut()?;
        let plan = context.domain().plan_account_service_checkpoint()?;
        let nobody = FanoutRequest::empty();
        let staged = context.stage_conversations(plan, nobody, update);
        staged.map_err(|refused| format!("refused: {refused:?}"))?;
        self.commit_staged_batch().await
    }

    /// Deletes everything that a backup does not contain. The relay notices it when it starts
    /// again.
    pub(crate) async fn lose_bulk_rows(&mut self) -> TestResult {
        for table in BULK_TABLES {
            while !self.keys(table)?.is_empty() {
                let row = BulkWrite::delete_range(table, first_key()?, last_key()?, 4_096)?;
                self.write_bulk_row(row).await?;
            }
        }
        Ok(())
    }

    /// The keys of all rows of a table.
    pub(crate) fn keys(&self, table: TableId) -> TestResult<BTreeSet<Vec<u8>>> {
        let mut keys = BTreeSet::new();
        let mut start = first_key()?;
        loop {
            let plan = ReadPlan::range(table, start, last_key()?, 4_096, 16 * 1_024 * 1_024)?;
            let read = self.read_rows(plan)?;
            let found = read.records.iter();
            keys.extend(found.map(|record| record.key.as_bytes().to_vec()));
            let Some(last) = keys.last().filter(|_| read.truncated) else {
                return Ok(keys);
            };
            start = StoredKey::new([last, &[0][..]].concat())?;
        }
    }
}

fn first_key() -> TestResult<StoredKey> {
    Ok(StoredKey::new(vec![0])?)
}

fn last_key() -> TestResult<StoredKey> {
    Ok(StoredKey::new(vec![u8::MAX; 64])?)
}
