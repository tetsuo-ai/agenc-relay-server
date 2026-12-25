//! Coordinator history metadata, durable admission, and bounded authenticated reads.

mod capture;
mod index;
mod maintenance;
mod query;

use std::collections::BTreeMap;

use agenc_relay_domain::{HistoryPolicy, HistoryPosition};
use agenc_relay_storage::history_records::{HistoryControlRecord, HistoryRowReference};
use agenc_relay_types::ChannelInstanceId;

use crate::RuntimeError;
use crate::budget::{
    BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort, MemoryCharge, MemoryPermit,
};
use crate::sync::Arc;

pub(crate) use capture::HistoryMutation;
pub(crate) use query::{HISTORY_PAGE_MESSAGES, HistoryMaterialized, HistorySnapshot};

/// How many channels can have a history.
const MAX_CHANNELS: usize = 4_096;
/// How many messages all channels together can keep, if there is memory for the index of them.
const MAX_MESSAGES: u64 = 262_144;
/// One channel gets at most this part of the messages, so that it cannot take the place of all.
const CHANNEL_SHARE: u64 = 4;
const MAX_CHANNEL_BYTES: u64 = 67_108_864;
const MAX_TOTAL_BYTES: u64 = 1_073_741_824;
/// The index of the messages gets at most this part of the memory of the relay.
const INDEX_SHARE: u64 = 8;
/// The memory that the index takes for one message: its row here, its place in the index of the
/// whole database, and the key there. That is about 350 bytes.
const MESSAGE_CHARGE: u64 = 512;
/// The same for one channel, with the room for its first messages.
const CHANNEL_CHARGE: u64 = 2_048;
const DECODE_WORKING_CHARGE: u64 = 262_144;
const CONTROL_WORKING_CHARGE: u64 = 32_768;

pub(crate) struct HistoryState {
    enabled: bool,
    coordinator: bool,
    default: HistoryPolicy,
    budget: Arc<MemoryBudget>,
    maximum_messages: u64,
    message_count: u64,
    logical_bytes: u64,
    channels: BTreeMap<ChannelInstanceId, HistoryChannel>,
    queries: Arc<std::sync::atomic::AtomicUsize>,
}

struct HistoryChannel {
    control: HistoryControlRecord,
    rows: BTreeMap<u64, HistoryRow>,
    /// When the time of the first message is over, in Unix milliseconds. This follows from `rows`.
    first_expiry: Option<u64>,
    available_results: u64,
    _permit: MemoryPermit,
}

struct HistoryRow {
    reference: HistoryRowReference,
    logical_bytes: u64,
    _permit: MemoryPermit,
}

#[cfg(test)]
impl crate::state_core::StateCoreContext {
    pub(crate) fn enable_history_for_test(&mut self, coordinator: bool) {
        self.history = Some(HistoryState {
            enabled: true,
            coordinator,
            default: HistoryPolicy::TwentyFourHours,
            maximum_messages: maximum_messages(self.budget.capacity()),
            budget: Arc::clone(&self.budget),
            message_count: 0,
            logical_bytes: 0,
            channels: BTreeMap::new(),
            queries: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        });
    }
}

impl HistoryChannel {
    fn new(control: HistoryControlRecord, permit: MemoryPermit) -> Self {
        Self {
            control,
            rows: BTreeMap::new(),
            first_expiry: None,
            available_results: 0,
            _permit: permit,
        }
    }

    fn insert(&mut self, row: HistoryRow) -> Result<(), RuntimeError> {
        let expiry = row.reference.expires_unix_milliseconds;
        self.first_expiry = Some(self.first_expiry.map_or(expiry, |first| first.min(expiry)));
        match self.rows.insert(row.reference.channel_sequence, row) {
            Some(_) => Err(corrupt()),
            None => Ok(()),
        }
    }

    fn remove(&mut self, sequences: &[u64]) -> Result<(), RuntimeError> {
        for sequence in sequences {
            self.rows.remove(sequence).ok_or_else(corrupt)?;
        }
        if !sequences.is_empty() {
            let expiries = self.rows.values();
            self.first_expiry = expiries
                .map(|row| row.reference.expires_unix_milliseconds)
                .min();
        }
        Ok(())
    }

    /// Whether the time of a message is over.
    fn has_expired(&self, now: u64) -> bool {
        self.first_expiry.is_some_and(|expiry| expiry <= now)
    }
}

impl HistoryRow {
    fn position(&self) -> Result<HistoryPosition, RuntimeError> {
        HistoryPosition::new(
            self.reference.channel_sequence,
            agenc_relay_types::MessageId::from_bytes(self.reference.message_id),
            self.reference.received_unix_milliseconds,
        )
        .map_err(|_| corrupt())
    }
}

/// How many messages fit into the part of the memory that the index can have.
fn maximum_messages(pool: u64) -> u64 {
    MAX_MESSAGES.min(pool / INDEX_SHARE / MESSAGE_CHARGE)
}

/// Whether a start has room for so many stored messages.
pub(crate) fn has_room(messages: u64, pool: u64) -> bool {
    messages <= maximum_messages(pool)
}

fn acquire(budget: &MemoryBudget, bytes: u64) -> Result<MemoryPermit, RuntimeError> {
    let mut batch =
        budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::fixed(bytes)])?)?;
    batch.split_exact(bytes).ok_or(RuntimeError::InvalidValue)
}

fn corrupt() -> RuntimeError {
    RuntimeError::Storage(agenc_relay_storage::StorageError::StaleState)
}

fn retention_seconds(policy: HistoryPolicy) -> Option<u32> {
    match policy {
        HistoryPolicy::Off => None,
        HistoryPolicy::OneHour => Some(3_600),
        HistoryPolicy::TwentyFourHours => Some(86_400),
        HistoryPolicy::SevenDays => Some(604_800),
    }
}
