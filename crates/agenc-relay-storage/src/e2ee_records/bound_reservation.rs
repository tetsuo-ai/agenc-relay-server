//! Original signed reservation consumed by the registered BIND of a group.
#![forbid(unsafe_code)]

use crate::codec::{Decoder, Encoder};
use crate::{StorageError, StoredKey};

/// Table-23 kind of the winning reservation owner.
pub const KIND: u16 = 27;
/// One original immutable record per conversation and accepted binding.
pub const PREFIX: &[u8] = b"bound-reservation/v1/";
const BODY: usize = 2 + 3 * 32 + 16;

/// The exact signed grant selected by BIND in the same committed receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundReservation {
    /// Conversation in the accepted binding.
    pub conversation: [u8; 32],
    /// Complete semantic binding identifier.
    pub binding: [u8; 32],
    /// The 16-byte reservation selected on the physical BIND command.
    pub reservation: [u8; 16],
    /// Address of the complete originally signed Reservation envelope.
    pub object: [u8; 32],
}
impl BoundReservation {
    /// Exact storage key, including the binding to avoid confusing different generations.
    pub fn key(&self) -> Result<StoredKey, StorageError> {
        super::key_of(&[PREFIX, &self.conversation, &self.binding])
    }
    /// Serialize the immutable original receipt.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut writer = Encoder::with_capacity(BODY, BODY)?;
        writer.put_u16(1)?;
        writer.put_fixed(&self.conversation)?;
        writer.put_fixed(&self.binding)?;
        writer.put_fixed(&self.reservation)?;
        writer.put_fixed(&self.object)?;
        super::wrap(KIND, writer.finish())
    }
    /// Recover a size-bounded row only at the original storage address.
    pub fn decode_keyed(key: &StoredKey, bytes: &[u8]) -> Result<Self, StorageError> {
        let row = Self::decode(bytes)?;
        if row.key()? != *key {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(row)
    }
    /// Decode the complete fixed-width grant receipt.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != BODY + 12 {
            return Err(StorageError::InvalidEncoding);
        }
        let inner = super::unwrap(KIND, bytes)?;
        let mut reader = Decoder::new(&inner);
        if reader.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let row = Self {
            conversation: reader.array()?,
            binding: reader.array()?,
            reservation: reader.array()?,
            object: reader.array()?,
        };
        reader.finish()?;
        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn original_consumed_grant_is_bound_to_its_independent_conversation_and_binding()
    -> Result<(), StorageError> {
        let selected = BoundReservation {
            conversation: [1; 32],
            binding: [2; 32],
            reservation: [3; 16],
            object: [4; 32],
        };
        let bytes = selected.encode()?;
        let key = selected.key()?;
        let encoded = crate::PersistentRecordValue::new(
            crate::TableId::E2eeState,
            KIND,
            1,
            0,
            None,
            Vec::new(),
            bytes.clone(),
        )?
        .encode()?;
        crate::validate_record_plaintext(crate::TableId::E2eeState, &key, 1, &encoded)?;
        assert_eq!(BoundReservation::decode_keyed(&key, &bytes)?, selected);
        assert_eq!(super::super::record_kind_for_key(&key)?, KIND);
        for wrong in [
            BoundReservation {
                binding: [5; 32],
                ..selected
            },
            BoundReservation {
                conversation: [5; 32],
                ..selected
            },
        ] {
            assert!(BoundReservation::decode_keyed(&wrong.key()?, &bytes).is_err());
        }
        assert!(
            BoundReservation::decode_keyed(
                &key,
                bytes
                    .strip_suffix(
                        bytes
                            .last_chunk::<1>()
                            .ok_or(StorageError::InvalidEncoding)?
                    )
                    .ok_or(StorageError::InvalidEncoding)?
            )
            .is_err()
        );
        let mut extra = bytes;
        extra.push(0);
        assert!(BoundReservation::decode_keyed(&key, &extra).is_err());
        Ok(())
    }
}
