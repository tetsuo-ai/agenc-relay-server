//! What operators do to accounts and channels.

use agenc_relay_types::{AccountId, ChannelInstanceId, UtcSecond};

use super::channel::PersistencePolicy;
use super::{DomainState, next_revision};
use crate::DomainError;

impl DomainState {
    /// Applies one committed bounded account suspension.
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

    /// Removes one committed account suspension.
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

    /// Returns whether account authority is suspended at `now`.
    #[must_use]
    pub fn account_is_suspended(&self, account_id: AccountId, now: UtcSecond) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(|account| account.is_suspended(now))
    }

    /// Returns whether the verified audit chain retains a suspension entry,
    /// including one whose bounded effect has already expired.
    #[must_use]
    pub fn account_has_admin_suspension(&self, account_id: AccountId) -> bool {
        self.accounts
            .get(&account_id)
            .is_some_and(|account| account.admin_suspension_expires_at.is_some())
    }

    /// Applies one committed channel-delivery quarantine. The channel keeps its revision, because
    /// the edges do not hear of a quarantine and would refuse every event with a newer one.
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

    /// Returns whether new delivery to a channel is quarantined.
    #[must_use]
    pub fn channel_is_quarantined(&self, channel_id: ChannelInstanceId) -> bool {
        self.channels
            .get(&channel_id)
            .is_some_and(|channel| channel.admin_quarantined)
    }

    /// Counts one committed purge of a plaintext history. No channel changes with it.
    pub fn admin_purge_history(&mut self) -> Result<(), DomainError> {
        self.revision = next_revision(self.revision)?;
        Ok(())
    }
}
