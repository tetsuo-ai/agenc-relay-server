//! What operators do to accounts and channels.

use agenc_relay_types::{AccountId, ChannelInstanceId, UtcSecond};

use super::channel::PersistencePolicy;
use super::{DomainState, next_revision};
use crate::DomainError;

impl DomainState {
    /// Suspends an account until a certain time.
    pub fn admin_suspend_account(
        &mut self,
        account_id: AccountId,
        expires_at: UtcSecond,
    ) -> Result<(), DomainError> {
        let revision = next_revision(self.revision)?;
        let account = self
            .accounts
            .get_mut(&account_id)
            .ok_or(DomainError::NotFound)?;
        account.admin_suspension_expires_at = Some(expires_at);
        account.revision = revision;
        self.revision = revision;
        Ok(())
    }

    /// Ends the suspension of an account.
    pub fn admin_restore_account(&mut self, account_id: AccountId) -> Result<(), DomainError> {
        let revision = next_revision(self.revision)?;
        let account = self
            .accounts
            .get_mut(&account_id)
            .ok_or(DomainError::NotFound)?;
        if account.admin_suspension_expires_at.take().is_none() {
            return Err(DomainError::NotFound);
        }
        account.revision = revision;
        self.revision = revision;
        Ok(())
    }

    /// Whether an account is suspended at `now`.
    #[must_use]
    pub fn account_is_suspended(&self, account_id: AccountId, now: UtcSecond) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(|account| account.is_suspended(now))
    }

    /// Whether an account still has a suspension, even one that has run out.
    #[must_use]
    pub fn account_has_admin_suspension(&self, account_id: AccountId) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(|account| account.admin_suspension_expires_at.is_some())
    }

    /// Closes a registered channel. It keeps its revision, because the edges do not hear of this
    /// and would refuse every event with a newer one.
    pub fn admin_quarantine_channel(
        &mut self,
        channel_id: ChannelInstanceId,
    ) -> Result<(), DomainError> {
        let revision = next_revision(self.revision)?;
        let channel = self
            .channels
            .get_mut(&channel_id)
            .ok_or(DomainError::NotFound)?;
        if channel.persistence != PersistencePolicy::Registered || channel.admin_quarantined {
            return Err(DomainError::NotFound);
        }
        channel.admin_quarantined = true;
        self.revision = revision;
        Ok(())
    }

    /// Whether an operator has closed the channel.
    #[must_use]
    pub fn channel_is_quarantined(&self, channel_id: ChannelInstanceId) -> bool {
        self.channels
            .get(&channel_id)
            .is_some_and(|channel| channel.admin_quarantined)
    }

    /// Gives the deletion of a history its revision. No channel changes with it.
    pub fn admin_purge_history(&mut self) -> Result<(), DomainError> {
        self.revision = next_revision(self.revision)?;
        Ok(())
    }
}
