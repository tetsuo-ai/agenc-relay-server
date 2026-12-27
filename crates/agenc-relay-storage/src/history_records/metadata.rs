//! What the coordinator keeps of a page that it has given to an edge: enough to make the same page
//! again, but no text of a message.

use crate::StorageError;
use crate::codec::{Decoder, Encoder};
use agenc_relay_types::ChannelName;

use super::{HistoryAuthorizationBinding, MAX_HISTORY_QUERY_MESSAGES, text};

/// The longest request for the history.
pub const MAX_HISTORY_REQUEST_BYTES: usize = 1_024;

/// The request of the edge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryRequestIdentity {
    /// The key of the row. The same request has the same key every time.
    pub replay_key: [u8; 64],
    /// The ID that the edge gave to the request.
    pub request_id: [u8; 16],
    /// The digest of the request.
    pub request_object_id: [u8; 32],
    /// The request as it came.
    pub request_object: Vec<u8>,
}

impl HistoryRequestIdentity {
    pub(super) fn encode(&self, encoder: &mut Encoder) -> Result<(), StorageError> {
        if self.request_object.is_empty() || self.request_object.len() > MAX_HISTORY_REQUEST_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        encoder.put_fixed(&self.replay_key)?;
        encoder.put_fixed(&self.request_id)?;
        encoder.put_fixed(&self.request_object_id)?;
        encoder.put_vector_u32(&self.request_object)
    }

    pub(super) fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        let record = Self {
            replay_key: decoder.array()?,
            request_id: decoder.array()?,
            request_object_id: decoder.array()?,
            request_object: decoder.vector_u32(MAX_HISTORY_REQUEST_BYTES)?.to_vec(),
        };
        if record.request_object.is_empty() {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(record)
    }
}

/// Names a message in the history. The message can be deleted all the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryRowReference {
    /// The number of the message in its channel.
    pub channel_sequence: u64,
    /// The ID of the message.
    pub message_id: [u8; 16],
    /// When the relay received it.
    pub received_unix_milliseconds: u64,
    /// When its time is over.
    pub expires_unix_milliseconds: u64,
}

impl HistoryRowReference {
    fn encode(self, encoder: &mut Encoder) -> Result<(), StorageError> {
        encoder.put_u64(self.channel_sequence)?;
        encoder.put_fixed(&self.message_id)?;
        encoder.put_u64(self.received_unix_milliseconds)?;
        encoder.put_u64(self.expires_unix_milliseconds)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        Ok(Self {
            channel_sequence: decoder.u64()?,
            message_id: decoder.array()?,
            received_unix_milliseconds: decoder.u64()?,
            expires_unix_milliseconds: decoder.u64()?,
        })
    }
}

/// A page without the text of its messages.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryPageMetadata {
    /// Who could read it, and by which right.
    pub authorization: HistoryAuthorizationBinding,
    /// The channel.
    pub channel_id: [u8; 16],
    /// The name of the channel as the page has it.
    pub channel_name: String,
    /// The same for all pages of an answer.
    pub snapshot_token: [u8; 32],
    /// The generation of the relay at the first page. Later messages are not in the answer.
    pub state_cut: u64,
    /// The number of the page, from 0.
    pub page_sequence: u32,
    /// What the edge has to send for the next page.
    pub next_cursor: Option<[u8; 32]>,
    /// The messages, in the order of their numbers.
    pub selected: Vec<HistoryRowReference>,
    /// When the page was made.
    pub created_unix_milliseconds: u64,
    /// Until when the edge can get the same page again.
    pub deadline_unix_milliseconds: u64,
}

impl HistoryPageMetadata {
    /// Checks that these values are possible together.
    pub fn validate(&self) -> Result<(), StorageError> {
        self.authorization.validate()?;
        if ChannelName::parse(&self.channel_name).is_err()
            || self.state_cut == 0
            || self.selected.len() > MAX_HISTORY_QUERY_MESSAGES
            || self.deadline_unix_milliseconds <= self.created_unix_milliseconds
        {
            return Err(StorageError::InvalidEncoding);
        }
        let mut previous = 0;
        for row in &self.selected {
            if row.channel_sequence <= previous
                || row.channel_sequence > self.state_cut
                || row.expires_unix_milliseconds <= row.received_unix_milliseconds
            {
                return Err(StorageError::InvalidEncoding);
            }
            previous = row.channel_sequence;
        }
        Ok(())
    }

    pub(super) fn encode(&self, encoder: &mut Encoder) -> Result<(), StorageError> {
        self.validate()?;
        self.authorization.encode(encoder)?;
        encoder.put_fixed(&self.channel_id)?;
        encoder.put_vector_u32(self.channel_name.as_bytes())?;
        encoder.put_fixed(&self.snapshot_token)?;
        encoder.put_u64(self.state_cut)?;
        encoder.put_u32(self.page_sequence)?;
        put_optional_hash(encoder, self.next_cursor)?;
        encoder.put_u64(self.created_unix_milliseconds)?;
        encoder.put_u64(self.deadline_unix_milliseconds)?;
        encoder.put_u16(u16::try_from(self.selected.len()).map_err(|_| StorageError::Overflow)?)?;
        for row in &self.selected {
            row.encode(encoder)?;
        }
        Ok(())
    }

    pub(super) fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        let mut record = Self {
            authorization: HistoryAuthorizationBinding::decode(decoder)?,
            channel_id: decoder.array()?,
            channel_name: text(decoder, 64)?,
            snapshot_token: decoder.array()?,
            state_cut: decoder.u64()?,
            page_sequence: decoder.u32()?,
            next_cursor: take_optional_hash(decoder)?,
            created_unix_milliseconds: decoder.u64()?,
            deadline_unix_milliseconds: decoder.u64()?,
            selected: Vec::new(),
        };
        let count = usize::from(decoder.u16()?);
        if count > MAX_HISTORY_QUERY_MESSAGES {
            return Err(StorageError::LimitExceeded);
        }
        record
            .selected
            .try_reserve_exact(count)
            .map_err(|_| StorageError::AllocationFailed)?;
        for _ in 0..count {
            record.selected.push(HistoryRowReference::decode(decoder)?);
        }
        record.validate()?;
        Ok(record)
    }
}

fn put_optional_hash(encoder: &mut Encoder, hash: Option<[u8; 32]>) -> Result<(), StorageError> {
    match hash {
        None => encoder.put_u16(0),
        Some(hash) => {
            encoder.put_u16(1)?;
            encoder.put_fixed(&hash)
        }
    }
}

fn take_optional_hash(decoder: &mut Decoder<'_>) -> Result<Option<[u8; 32]>, StorageError> {
    match decoder.u16()? {
        0 => Ok(None),
        1 => Ok(Some(decoder.array()?)),
        _ => Err(StorageError::InvalidEncoding),
    }
}
