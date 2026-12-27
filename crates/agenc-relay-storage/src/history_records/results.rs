//! The row with which the coordinator answers the same request for the history once more.

use crate::codec::{Decoder, Encoder};
use crate::records::{federation_body, federation_object};
use crate::{StorageError, TableId};

use super::{HistoryPageMetadata, HistoryRequestIdentity, version};

/// The kind of the row in the table `request_result`.
pub const HISTORY_COORDINATOR_RESULT_KIND: u16 = 2;
/// The longest body of the row.
pub const MAX_HISTORY_RESULT_RECORD_BYTES: usize = 8_192;

/// Whether the page can still be made.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryResultStatus {
    /// It can, as long as its messages are there and the right to read them has not changed.
    Available,
    /// It cannot any more. From now on every answer to the request is `history_expired`.
    Expired {
        /// The digest of that answer.
        result_object_id: [u8; 32],
    },
}

/// A request for the history and the page that was the answer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryCoordinatorResultRecord {
    /// The request.
    pub request: HistoryRequestIdentity,
    /// The digest of the page. A page that is made again has to have the same one.
    pub original_result_object_id: [u8; 32],
    /// The page.
    pub page: HistoryPageMetadata,
    /// Whether it can still be made.
    pub status: HistoryResultStatus,
}

impl HistoryCoordinatorResultRecord {
    /// Writes the body of the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = encoder()?;
        self.request.encode(&mut encoder)?;
        encoder.put_fixed(&self.original_result_object_id)?;
        self.page.encode(&mut encoder)?;
        match self.status {
            HistoryResultStatus::Available => encoder.put_u16(0)?,
            HistoryResultStatus::Expired { result_object_id } => {
                encoder.put_u16(1)?;
                encoder.put_fixed(&result_object_id)?;
            }
        }
        let object = encoder.finish();
        federation_body(
            TableId::RequestResult,
            HISTORY_COORDINATOR_RESULT_KIND,
            &object,
        )
    }

    /// Reads the body of the row.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        if body.len() > MAX_HISTORY_RESULT_RECORD_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut decoder = Decoder::new(federation_object(
            TableId::RequestResult,
            HISTORY_COORDINATOR_RESULT_KIND,
            body,
        )?);
        version(&mut decoder)?;
        let record = Self {
            request: HistoryRequestIdentity::decode(&mut decoder)?,
            original_result_object_id: decoder.array()?,
            page: HistoryPageMetadata::decode(&mut decoder)?,
            status: match decoder.u16()? {
                0 => HistoryResultStatus::Available,
                1 => HistoryResultStatus::Expired {
                    result_object_id: decoder.array()?,
                },
                _ => return Err(StorageError::InvalidEncoding),
            },
        };
        decoder.finish()?;
        Ok(record)
    }
}

fn encoder() -> Result<Encoder, StorageError> {
    let mut encoder = Encoder::with_capacity(
        MAX_HISTORY_RESULT_RECORD_BYTES - 12,
        MAX_HISTORY_RESULT_RECORD_BYTES - 12,
    )?;
    encoder.put_u16(super::HISTORY_BODY_VERSION)?;
    Ok(encoder)
}
