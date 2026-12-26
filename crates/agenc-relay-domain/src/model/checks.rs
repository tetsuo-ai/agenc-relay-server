//! Whether the parts of the state fit together. A start asks before it trusts what the database
//! holds.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_types::{AccountId, UserId};

use super::DomainState;
use super::account::Principal;
use super::channel::{ChannelState, Visibility};
use super::limits::{
    MAX_CHANNELS_PER_SESSION, MAX_CONTACTS_PER_ACCOUNT, MAX_INVITES_NETWORK_WIDE,
    MAX_MONITORED_NICKNAMES, MAX_RESERVED_NICKNAMES, MAX_SESSIONS_PER_ACCOUNT,
};
use super::session::SessionState;
use crate::DomainError;

pub(super) fn validate_network_invite_count(
    invite_counts: impl IntoIterator<Item = usize>,
) -> Result<(), DomainError> {
    let mut total = 0_usize;
    for count in invite_counts {
        total = total
            .checked_add(count)
            .ok_or(DomainError::InvariantViolation)?;
        if total > MAX_INVITES_NETWORK_WIDE {
            return Err(DomainError::InvariantViolation);
        }
    }
    Ok(())
}

impl DomainState {
    /// Checks every cross-index and model invariant without changing state.
    pub fn validate(&self) -> Result<(), DomainError> {
        self.validate_sessions()?;
        self.validate_channels()?;
        self.validate_accounts()
    }

    fn validate_sessions(&self) -> Result<(), DomainError> {
        let monitored: usize = self
            .sessions
            .values()
            .map(|session| session.monitored_nicknames.len())
            .sum();
        let of_accounts: usize = self.account_sessions.values().map(BTreeSet::len).sum();
        let with_account = self
            .sessions
            .values()
            .filter(|session| session.account_id.is_some())
            .count();
        if self.sessions.len() != self.session_ids.len()
            || self.sessions.len() != self.nicknames.len()
            || self.sessions.len() != self.public_cloaks.len()
            || of_accounts != with_account
            || self.watchers.len() != monitored
        {
            return Err(DomainError::InvariantViolation);
        }
        for (user_id, session) in &self.sessions {
            self.validate_session(user_id, session)?;
        }
        Ok(())
    }

    fn validate_session(
        &self,
        user_id: &UserId,
        session: &SessionState,
    ) -> Result<(), DomainError> {
        if user_id != &session.user_id
            || self.session_ids.get(&session.session_id) != Some(user_id)
            || self.nicknames.get(&session.nickname) != Some(user_id)
            || self.public_cloaks.get(&session.public_cloak) != Some(user_id)
            || session.account_id.is_some_and(|account_id| {
                self.account_sessions
                    .get(&account_id)
                    .is_none_or(|sessions| !sessions.contains(user_id))
            })
            || session.joined_channels.len() > MAX_CHANNELS_PER_SESSION
            || session.monitored_nicknames.len() > MAX_MONITORED_NICKNAMES
            || session
                .monitored_nicknames()
                .any(|nickname| !self.watchers.contains(nickname, *user_id))
        {
            return Err(DomainError::InvariantViolation);
        }
        self.validate_session_account(session)?;
        if session.joined_channels.iter().any(|channel_id| {
            self.channels
                .get(channel_id)
                .is_none_or(|channel| !channel.memberships.contains_key(user_id))
        }) {
            return Err(DomainError::InvariantViolation);
        }
        Ok(())
    }

    fn validate_session_account(&self, session: &SessionState) -> Result<(), DomainError> {
        let consistent = match session.account_id {
            Some(account_id) => self.accounts.get(&account_id).is_some_and(|account| {
                account.session_generation == session.account_session_generation
                    && session
                        .device
                        .is_none_or(|device| account.devices.get(device).is_some())
            }),
            None => session.device.is_none() && session.account_session_generation.get() == 0,
        };
        if consistent {
            Ok(())
        } else {
            Err(DomainError::InvariantViolation)
        }
    }

    fn validate_channels(&self) -> Result<(), DomainError> {
        let all = self.channels.values();
        let listed = all.filter(|channel| channel.visibility == Visibility::Listed);
        let listed = listed.map(|channel| &channel.channel_id);
        if self.channels.len() != self.channel_names.len() || !listed.eq(&self.listed_channels) {
            return Err(DomainError::InvariantViolation);
        }
        validate_network_invite_count(self.channels.values().map(|channel| channel.invites.len()))?;
        for (channel_id, channel) in &self.channels {
            channel.validate()?;
            if channel_id != &channel.channel_id
                || self.channel_names.get(&channel.name) != Some(channel_id)
            {
                return Err(DomainError::InvariantViolation);
            }
            self.validate_channel_memberships(channel)?;
        }
        Ok(())
    }

    fn validate_channel_memberships(&self, channel: &ChannelState) -> Result<(), DomainError> {
        if channel
            .role_grants
            .keys()
            .any(|account_id| !self.accounts.contains_key(account_id))
        {
            return Err(DomainError::InvariantViolation);
        }
        if channel.invites.values().any(|invite| match invite.target {
            Principal::Account(account_id) => !self.accounts.contains_key(&account_id),
            Principal::Guest(user_id) => !self.sessions.contains_key(&user_id),
        }) {
            return Err(DomainError::InvariantViolation);
        }
        // `ChannelState::validate` already proved every membership is keyed
        // by its own user, so only the cross-index relations remain.
        for (user_id, membership) in &channel.memberships {
            let Some(session) = self.sessions.get(user_id) else {
                return Err(DomainError::InvariantViolation);
            };
            if membership.account_id != session.account_id
                || !session.joined_channels.contains(&channel.channel_id)
            {
                return Err(DomainError::InvariantViolation);
            }
        }
        Ok(())
    }

    fn validate_accounts(&self) -> Result<(), DomainError> {
        let mut reservations = 0;
        for (account_id, account) in &self.accounts {
            if account_id != &account.account_id
                || account.contacts.len() > MAX_CONTACTS_PER_ACCOUNT
                || account.reserved_nicknames.len() > MAX_RESERVED_NICKNAMES
                || (account.roster_number == 0 && !account.devices.as_slice().is_empty())
                || account
                    .reserved_nicknames
                    .iter()
                    .any(|nickname| self.reserved_nicknames.get(nickname) != Some(account_id))
            {
                return Err(DomainError::InvariantViolation);
            }
            reservations += account.reserved_nicknames.len();
        }
        if reservations != self.reserved_nicknames.len() {
            return Err(DomainError::InvariantViolation);
        }
        self.validate_account_sessions()
    }

    /// Checks the rules for all sessions of an account together: the limit for
    /// sessions without a device, one session per device and reserved nicknames.
    fn validate_account_sessions(&self) -> Result<(), DomainError> {
        let mut without_device = BTreeMap::<AccountId, usize>::new();
        let mut devices = BTreeSet::new();
        for session in self.sessions.values() {
            if self
                .reserved_nicknames
                .get(&session.nickname)
                .is_some_and(|owner| Some(*owner) != session.account_id)
            {
                return Err(DomainError::InvariantViolation);
            }
            let Some(account_id) = session.account_id else {
                continue;
            };
            let allowed = if let Some(device) = session.device {
                devices.insert((account_id, device))
            } else {
                let count = without_device.entry(account_id).or_default();
                *count += 1;
                *count <= MAX_SESSIONS_PER_ACCOUNT
            };
            if !allowed {
                return Err(DomainError::InvariantViolation);
            }
        }
        Ok(())
    }
}
