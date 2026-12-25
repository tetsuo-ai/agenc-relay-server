//! History query recovery stores identities and hashes, never message bodies.

use crate::codec::{Decoder, Encoder};
use crate::{ProtocolRecordBody, StorageError, TableId};

use super::{HistoryPageMetadata, HistoryRequestIdentity, version};

/// The arm of the request-result table that keeps a history result without its messages.
pub const HISTORY_COORDINATOR_RESULT_KIND: u16 = 2;
/// Complete metadata body ceiling, including its protocol wrapper.
pub const MAX_HISTORY_RESULT_RECORD_BYTES: usize = 8_192;

/// A successful history page can undergo only one terminal expiry transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryResultStatus {
    /// The exact page may be reconstructed while every original gate still holds.
    Available,
    /// Every later retry returns the same history_expired object.
    Expired {
        /// Digest of the canonical terminal result reconstructed from request and original ID.
        result_object_id: [u8; 32],
    },
}

/// Durable coordinator outcome that retains no response frames.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryCoordinatorResultRecord {
    /// Exact request and replay binding.
    pub request: HistoryRequestIdentity,
    /// Digest the successful page must reproduce byte-for-byte.
    pub original_result_object_id: [u8; 32],
    /// Original page selection and authorization facts.
    pub page: HistoryPageMetadata,
    /// Available or permanently expired; never re-execute the selector.
    pub status: HistoryResultStatus,
}

impl HistoryCoordinatorResultRecord {
    /// Encodes the table/kind-bound metadata body.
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
        wrap(HISTORY_COORDINATOR_RESULT_KIND, encoder.finish())
    }

    /// Decodes only bounded metadata; response body fields do not exist in this arm.
    pub fn decode(body: &[u8]) -> Result<Self, StorageError> {
        let inner = unwrap(HISTORY_COORDINATOR_RESULT_KIND, body)?;
        let mut decoder = Decoder::new(inner.canonical_object());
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

fn wrap(kind: u16, body: Vec<u8>) -> Result<Vec<u8>, StorageError> {
    ProtocolRecordBody::new(TableId::RequestResult, kind, 1, body)?.encode()
}

fn unwrap(kind: u16, body: &[u8]) -> Result<ProtocolRecordBody, StorageError> {
    if body.len() > MAX_HISTORY_RESULT_RECORD_BYTES {
        return Err(StorageError::LimitExceeded);
    }
    ProtocolRecordBody::decode(TableId::RequestResult, kind, body)
}
