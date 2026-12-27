//! The state as the database keeps it.

use agenc_relay_types::{AccountId, ChannelInstanceId, MonotonicTick, Revision, UserId, UtcSecond};

use super::DomainState;
use crate::DomainError;
use crate::persist::{DurableAccount, DurableChannel};

impl DomainState {
    /// Makes the state again of what the database has.
    ///
    /// An invitation is stored with the time at which it ends. From here on it ends by the clock
    /// that is never set back.
    pub fn restore(
        revision: Revision,
        accounts: Vec<DurableAccount>,
        sessions: Vec<crate::DurableSession>,
        channels: Vec<DurableChannel>,
        monotonic_now: MonotonicTick,
        utc_now: UtcSecond,
    ) -> Result<Self, DomainError> {
        let mut state = Self::at_revision(revision);
        for account in accounts {
            if state.insert_account(account.into_state()?).is_some() {
                return Err(DomainError::InvariantViolation);
            }
        }
        for session in sessions {
            if !state.insert_session(session.into_state()?) {
                return Err(DomainError::InvariantViolation);
            }
        }
        for channel in channels {
            if !state.insert_channel(channel.into_state(monotonic_now, utc_now)?) {
                return Err(DomainError::InvariantViolation);
            }
        }
        state.validate()?;
        Ok(state)
    }

    /// An account as it is stored.
    #[must_use]
    pub fn durable_account(&self, account_id: AccountId) -> Option<DurableAccount> {
        self.accounts
            .get(&account_id)
            .map(DurableAccount::from_state)
    }

    /// A session as it is stored.
    #[must_use]
    pub fn durable_session(&self, user_id: UserId) -> Option<crate::DurableSession> {
        self.sessions
            .get(&user_id)
            .map(crate::DurableSession::from_state)
    }

    /// A channel as it is stored.
    #[must_use]
    pub fn durable_channel(&self, channel_id: ChannelInstanceId) -> Option<DurableChannel> {
        self.channels
            .get(&channel_id)
            .map(DurableChannel::from_state)
    }

    /// All accounts as they are stored, in the order of their IDs.
    pub fn durable_accounts(&self) -> impl Iterator<Item = DurableAccount> + '_ {
        self.accounts.values().map(DurableAccount::from_state)
    }

    /// All channels as they are stored, in the order of their IDs.
    pub fn durable_channels(&self) -> impl Iterator<Item = DurableChannel> + '_ {
        self.channels.values().map(DurableChannel::from_state)
    }
}
