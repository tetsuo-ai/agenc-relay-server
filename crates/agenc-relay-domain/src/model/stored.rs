//! The state as the database has it.

use agenc_relay_types::{AccountId, ChannelInstanceId, MonotonicTick, Revision, UserId, UtcSecond};

use super::DomainState;
use crate::DomainError;
use crate::persist::{DurableAccount, DurableChannel};

impl DomainState {
    /// Rebuilds the complete coordinator authority recovered from live rows.
    ///
    /// Durable invite expiries are rebased from UTC onto this process's
    /// monotonic clock before the resulting state is validated.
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
            let channel = channel.into_state(monotonic_now, utc_now)?;
            let replaced_name = state
                .channel_names
                .insert(channel.name.clone(), channel.channel_id)
                .is_some();
            if replaced_name || state.insert_channel(channel).is_some() {
                return Err(DomainError::InvariantViolation);
            }
        }
        state.validate()?;
        Ok(state)
    }

    /// Projects one account into its persisted value.
    #[must_use]
    pub fn durable_account(&self, account_id: AccountId) -> Option<DurableAccount> {
        self.accounts
            .get(&account_id)
            .map(DurableAccount::from_state)
    }

    /// Projects one logical session into its persisted value.
    #[must_use]
    pub fn durable_session(&self, user_id: UserId) -> Option<crate::DurableSession> {
        self.sessions
            .get(&user_id)
            .map(crate::DurableSession::from_state)
    }

    /// Projects one channel into its persisted value.
    #[must_use]
    pub fn durable_channel(&self, channel_id: ChannelInstanceId) -> Option<DurableChannel> {
        self.channels
            .get(&channel_id)
            .map(DurableChannel::from_state)
    }

    /// Iterates every account projection in ascending Account ID order.
    pub fn durable_accounts(&self) -> impl Iterator<Item = DurableAccount> + '_ {
        self.accounts.values().map(DurableAccount::from_state)
    }

    /// Iterates every channel projection in ascending instance order.
    pub fn durable_channels(&self) -> impl Iterator<Item = DurableChannel> + '_ {
        self.channels.values().map(DurableChannel::from_state)
    }
}
