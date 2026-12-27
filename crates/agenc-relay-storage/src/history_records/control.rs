//! The control row of a channel: how much history it has, and how far a purge has come.

use agenc_relay_types::ChannelInstanceId;

use crate::StorageError;
use crate::codec::{Decoder, Encoder};

use super::{HISTORY_BODY_VERSION, version};

/// The longest body of a control row.
const MAX_CONTROL_BYTES: usize = 128;
/// The bytes that describe a purge. They are zero as long as there is none, so a purge does not
/// make the row larger, and it can begin in a full database.
const PURGE_BYTES: usize = 56;
const MAX_CHANNEL_MESSAGES: u64 = 65_536;
const MAX_CHANNEL_LOGICAL_BYTES: u64 = 67_108_864;

/// Whether an operator has a history deleted at the moment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryPurgeState {
    /// No.
    Idle,
    /// Yes. Nobody gets these messages any more, but not all of them are deleted yet.
    Active {
        /// The number of the last message that is deleted.
        cutoff_sequence: u64,
        /// The number up to which the deletion has come.
        last_scanned_sequence: u64,
        /// The ID that the audit log has for the command.
        operation_id: [u8; 32],
        /// The number of the event in the audit log with which the command began.
        audit_intent_sequence: u64,
    },
}

/// The control row of a channel.
#[derive(Clone, Eq, PartialEq)]
pub struct HistoryControlRecord {
    /// The channel.
    pub channel_id: ChannelInstanceId,
    /// The generation of the relay in which the rules for reading this history changed last. An
    /// answer that was selected before is not delivered any more.
    pub history_authorization_generation: u64,
    /// The highest number that a message has had.
    pub high_water_sequence: u64,
    /// How many messages are stored, with those that a purge still has to delete.
    pub retained_message_count: u64,
    /// What their rows count against the limit of the database.
    pub retained_logical_bytes: u64,
    /// Nobody gets a message up to this number.
    pub purged_through: u64,
    /// The purge that is at work.
    pub purge: HistoryPurgeState,
}

impl HistoryControlRecord {
    /// The control row of a channel that has no messages yet.
    pub fn empty(
        channel_id: ChannelInstanceId,
        history_authorization_generation: u64,
    ) -> Result<Self, StorageError> {
        let record = Self {
            channel_id,
            history_authorization_generation,
            high_water_sequence: 0,
            retained_message_count: 0,
            retained_logical_bytes: 0,
            purged_through: 0,
            purge: HistoryPurgeState::Idle,
        };
        record.validate()?;
        Ok(record)
    }

    /// Checks that these values are possible together.
    pub fn validate(&self) -> Result<(), StorageError> {
        if self.history_authorization_generation == 0
            || self.retained_message_count > MAX_CHANNEL_MESSAGES
            || self.retained_logical_bytes > MAX_CHANNEL_LOGICAL_BYTES
            || self.retained_message_count > self.high_water_sequence
            || self.purged_through > self.high_water_sequence
            || (self.retained_message_count == 0) != (self.retained_logical_bytes == 0)
        {
            return Err(StorageError::InvalidEncoding);
        }
        self.validate_purge()
    }

    fn validate_purge(&self) -> Result<(), StorageError> {
        if let HistoryPurgeState::Active {
            cutoff_sequence,
            last_scanned_sequence,
            operation_id,
            audit_intent_sequence: _,
        } = self.purge
            && (cutoff_sequence > self.purged_through
                || last_scanned_sequence > cutoff_sequence
                || operation_id == [0; 32])
        {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(())
    }

    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        self.validate()?;
        let mut encoder = Encoder::with_capacity(MAX_CONTROL_BYTES, MAX_CONTROL_BYTES)?;
        encoder.put_u16(HISTORY_BODY_VERSION)?;
        encoder.put_fixed(self.channel_id.as_bytes())?;
        encoder.put_u64(self.history_authorization_generation)?;
        encoder.put_u64(self.high_water_sequence)?;
        encoder.put_u64(self.retained_message_count)?;
        encoder.put_u64(self.retained_logical_bytes)?;
        encoder.put_u64(self.purged_through)?;
        match self.purge {
            HistoryPurgeState::Idle => {
                encoder.put_u16(0)?;
                encoder.put_fixed(&[0; PURGE_BYTES])?;
            }
            HistoryPurgeState::Active {
                cutoff_sequence,
                last_scanned_sequence,
                operation_id,
                audit_intent_sequence,
            } => {
                encoder.put_u16(1)?;
                encoder.put_u64(cutoff_sequence)?;
                encoder.put_u64(last_scanned_sequence)?;
                encoder.put_fixed(&operation_id)?;
                encoder.put_u64(audit_intent_sequence)?;
            }
        }
        Ok(encoder.finish())
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        if body.len() > MAX_CONTROL_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut decoder = Decoder::new(body);
        version(&mut decoder)?;
        let record = Self {
            channel_id: ChannelInstanceId::from_bytes(decoder.array()?),
            history_authorization_generation: decoder.u64()?,
            high_water_sequence: decoder.u64()?,
            retained_message_count: decoder.u64()?,
            retained_logical_bytes: decoder.u64()?,
            purged_through: decoder.u64()?,
            purge: match decoder.u16()? {
                0 if decoder.array()? == [0; PURGE_BYTES] => HistoryPurgeState::Idle,
                0 => return Err(StorageError::InvalidEncoding),
                1 => HistoryPurgeState::Active {
                    cutoff_sequence: decoder.u64()?,
                    last_scanned_sequence: decoder.u64()?,
                    operation_id: decoder.array()?,
                    audit_intent_sequence: decoder.u64()?,
                },
                _ => return Err(StorageError::UnsupportedVersion),
            },
        };
        decoder.finish()?;
        record.validate()?;
        Ok(record)
    }
}
