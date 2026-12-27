//! By which right a page of the history was given out. If one of these values has changed since, for
//! example because the member has left and come back, the page is not made again.

use agenc_relay_types::AccountId;

use crate::StorageError;
use crate::codec::{Decoder, Encoder};

/// The right of a member at the time of the request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryAuthorizationBinding {
    /// The session.
    pub session_id: [u8; 16],
    /// The user of the session.
    pub user_id: [u8; 16],
    /// The account as text. A guest has none.
    pub account_id: Option<[u8; 24]>,
    /// The generation of the sessions of the account, or zero for a guest.
    pub account_session_generation: u64,
    /// The revision of the membership. Who leaves and comes back has another one.
    pub membership_revision: u64,
    /// See [`super::HistoryControlRecord::history_authorization_generation`].
    pub history_authorization_generation: u64,
}

impl HistoryAuthorizationBinding {
    /// Checks that these values are possible together.
    pub fn validate(self) -> Result<(), StorageError> {
        if self.membership_revision == 0
            || self.history_authorization_generation == 0
            || self.account_id.is_none() != (self.account_session_generation == 0)
        {
            return Err(StorageError::InvalidEncoding);
        }
        if let Some(account) = self.account_id {
            AccountId::parse_wire_bytes(&account).map_err(|_| StorageError::InvalidEncoding)?;
        }
        Ok(())
    }

    pub(super) fn encode(self, encoder: &mut Encoder) -> Result<(), StorageError> {
        self.validate()?;
        encoder.put_fixed(&self.session_id)?;
        encoder.put_fixed(&self.user_id)?;
        match self.account_id {
            None => encoder.put_u16(0)?,
            Some(account) => {
                encoder.put_u16(1)?;
                encoder.put_fixed(&account)?;
            }
        }
        encoder.put_u64(self.account_session_generation)?;
        encoder.put_u64(self.membership_revision)?;
        encoder.put_u64(self.history_authorization_generation)
    }

    pub(super) fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        let record = Self {
            session_id: decoder.array()?,
            user_id: decoder.array()?,
            account_id: match decoder.u16()? {
                0 => None,
                1 => Some(decoder.array()?),
                _ => return Err(StorageError::InvalidEncoding),
            },
            account_session_generation: decoder.u64()?,
            membership_revision: decoder.u64()?,
            history_authorization_generation: decoder.u64()?,
        };
        record.validate()?;
        Ok(record)
    }
}
