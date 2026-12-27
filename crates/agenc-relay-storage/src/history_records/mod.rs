//! The rows about the history of channels: a control row for each channel, its messages, and which
//! pages of them the coordinator has given to an edge.

use agenc_relay_types::ChannelInstanceId;

use crate::codec::Decoder;
use crate::{PersistentRecordValue, StorageError, StoredKey};

mod authorization;
mod control;
mod inventory;
mod message;
mod metadata;
mod results;

pub use authorization::HistoryAuthorizationBinding;
pub use control::{HistoryControlRecord, HistoryPurgeState};
pub(crate) use inventory::HistoryInventory;
pub use message::HistoryMessageRecord;
pub use metadata::{
    HistoryPageMetadata, HistoryRequestIdentity, HistoryRowReference, MAX_HISTORY_REQUEST_BYTES,
};
pub use results::{
    HISTORY_COORDINATOR_RESULT_KIND, HistoryCoordinatorResultRecord, HistoryResultStatus,
    MAX_HISTORY_RESULT_RECORD_BYTES,
};

/// The kind of the row of a message.
pub const HISTORY_MESSAGE_KIND: u16 = 1;
/// The kind of the control row of a channel.
pub const HISTORY_CONTROL_KIND: u16 = 2;
/// The longest body of a message.
pub const MAX_HISTORY_RECORD_BYTES: usize = 16_384;
/// How many messages one request for the history can bring.
pub const MAX_HISTORY_QUERY_MESSAGES: usize = 100;
/// The version of all of these bodies.
const HISTORY_BODY_VERSION: u16 = 1;

/// The key of a message: its channel and its number in the channel, which is not zero.
pub fn history_message_key(
    channel_id: ChannelInstanceId,
    channel_sequence: u64,
) -> Result<StoredKey, StorageError> {
    if channel_sequence == 0 {
        return Err(StorageError::InvalidEncoding);
    }
    history_key(channel_id, channel_sequence)
}

/// The key of the control row of a channel. It has the number zero and so comes before the messages.
pub fn history_control_key(channel_id: ChannelInstanceId) -> Result<StoredKey, StorageError> {
    history_key(channel_id, 0)
}

fn history_key(channel_id: ChannelInstanceId, sequence: u64) -> Result<StoredKey, StorageError> {
    StoredKey::new([&channel_id.as_bytes()[..], &sequence.to_be_bytes()].concat())
}

/// Returns the channel and the number in the key of a row.
pub fn parse_history_key(key: &StoredKey) -> Result<(ChannelInstanceId, u64), StorageError> {
    let mut decoder = Decoder::new(key.as_bytes());
    let channel = ChannelInstanceId::from_bytes(decoder.array()?);
    let sequence = decoder.u64()?;
    decoder.finish()?;
    Ok((channel, sequence))
}

/// Checks that a row of this kind can have this body.
pub(crate) fn validate_body(kind: u16, body: &[u8]) -> Result<(), StorageError> {
    match kind {
        HISTORY_MESSAGE_KIND => HistoryMessageRecord::decode(body).map(|_| ()),
        HISTORY_CONTROL_KIND => HistoryControlRecord::decode(body).map(|_| ()),
        _ => Err(StorageError::UnsupportedVersion),
    }
}

/// Checks that a row of the history lies under its key and ends at its time.
pub(crate) fn validate_binding(
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), StorageError> {
    let (channel, sequence) = parse_history_key(key)?;
    match value.record_kind() {
        HISTORY_MESSAGE_KIND => {
            let message = HistoryMessageRecord::decode(value.body())?;
            if channel != message.channel_id
                || sequence != message.channel_sequence
                || value.expires_at() != Some(message.expires_unix_milliseconds.div_ceil(1_000))
            {
                return Err(StorageError::StaleState);
            }
        }
        HISTORY_CONTROL_KIND => {
            let control = HistoryControlRecord::decode(value.body())?;
            if channel != control.channel_id || sequence != 0 || value.expires_at().is_some() {
                return Err(StorageError::StaleState);
            }
        }
        _ => return Err(StorageError::UnsupportedVersion),
    }
    Ok(())
}

/// Checks that the result of a request for the history lies under the replay key of the request.
pub(crate) fn validate_result_binding(
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), StorageError> {
    let result = HistoryCoordinatorResultRecord::decode(value.body())?;
    if key.as_bytes() != result.request.replay_key {
        return Err(StorageError::StaleState);
    }
    Ok(())
}

fn version(decoder: &mut Decoder<'_>) -> Result<(), StorageError> {
    if decoder.u16()? != HISTORY_BODY_VERSION {
        return Err(StorageError::UnsupportedVersion);
    }
    Ok(())
}

fn text(decoder: &mut Decoder<'_>, maximum: usize) -> Result<String, StorageError> {
    let text = std::str::from_utf8(decoder.vector_u32(maximum)?);
    text.map(str::to_owned)
        .map_err(|_| StorageError::InvalidEncoding)
}
