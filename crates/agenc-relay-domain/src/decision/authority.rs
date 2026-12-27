//! Who may do what.

use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, Nickname, Revision, UserId, UtcSecond,
};

use super::masks::effective_mask;
use crate::command::CanonicalCommandData;
use crate::{
    CanonicalCommand, CommandEnvelope, DomainError, DomainState, HistoryPolicy, ModeCommand,
    Principal, Role, SessionState,
};

/// A command that its sender may give, at least for some of its targets.
pub struct AuthorizedCommand {
    pub(super) user_id: UserId,
    pub(super) principal: Principal,
    pub(super) expected_state_revision: Revision,
    pub(super) command: CanonicalCommand,
}

impl AuthorizedCommand {
    /// The command alone. It has to be allowed again before it is planned with another state.
    #[must_use]
    pub fn into_command(self) -> CanonicalCommand {
        self.command
    }

    /// The command.
    #[must_use]
    pub const fn command(&self) -> &CanonicalCommand {
        &self.command
    }
}

pub(super) fn require_account(session: &SessionState) -> Result<AccountId, DomainError> {
    session.account_id.ok_or(DomainError::RegistrationRequired)
}

pub(super) fn require_role(actual: Role, required: Role) -> Result<(), DomainError> {
    if actual < required {
        return Err(DomainError::Forbidden);
    }
    Ok(())
}

impl DomainState {
    /// Whether somebody may give this command. Refusals that depend on a target of several come with
    /// the plan. What the command costs is for the runtime to charge.
    pub fn authorize(&self, envelope: CommandEnvelope) -> Result<AuthorizedCommand, DomainError> {
        let principal = self.authorize_inner(&envelope)?;
        Ok(AuthorizedCommand {
            user_id: envelope.user_id(),
            principal,
            expected_state_revision: envelope.expected_state_revision(),
            command: envelope.into_command(),
        })
    }

    fn authorize_inner(&self, envelope: &CommandEnvelope) -> Result<Principal, DomainError> {
        if envelope.expected_state_revision() != self.revision {
            return Err(DomainError::StaleRevision);
        }
        let Some(session) = self.sessions.get(&envelope.user_id()) else {
            return Err(DomainError::NotFound);
        };
        if !self.session_authority_available(envelope.user_id()) {
            return Err(DomainError::ServerBusy);
        }
        if session.session_id != envelope.session_id() {
            return Err(DomainError::StaleGeneration);
        }
        self.authorize_command(session, envelope.command())?;
        Ok(session.principal())
    }

    fn authorize_command(
        &self,
        session: &SessionState,
        command: &CanonicalCommand,
    ) -> Result<(), DomainError> {
        match command.data() {
            CanonicalCommandData::AccountSettings
            | CanonicalCommandData::Account(_)
            | CanonicalCommandData::Channel(_) => require_account(session).map(|_| ()),
            CanonicalCommandData::Mode(ModeCommand::ChannelChange(channel, _)) => {
                self.require_channel_role(session, channel, Role::HalfOperator)
            }
            CanonicalCommandData::Mode(
                ModeCommand::ChannelQuery(channel) | ModeCommand::ChannelList(channel, _),
            )
            | CanonicalCommandData::TopicQuery(channel) => {
                self.privacy_safe_channel(session, channel).map(|_| ())
            }
            CanonicalCommandData::Mode(ModeCommand::UserQuery(nickname))
                if nickname != &session.nickname =>
            {
                Err(DomainError::Forbidden)
            }
            CanonicalCommandData::Mode(ModeCommand::UserQuery(_)) => Ok(()),
            CanonicalCommandData::TopicSet(channel, _) => {
                self.authorize_topic_change(session, channel)
            }
            CanonicalCommandData::Invite(_, channel) => {
                self.require_channel_role(session, channel, Role::Operator)
            }
            CanonicalCommandData::Kick(channel, _, _) => {
                self.require_channel_role(session, channel, Role::HalfOperator)
            }
            CanonicalCommandData::Chathistory(channel_id, _) => {
                self.authorize_history(session, *channel_id)
            }
            _ => Ok(()),
        }
    }

    /// The channel of that name, if the session may know of it.
    pub(super) fn privacy_safe_channel<'a>(
        &'a self,
        session: &SessionState,
        name: &ChannelName,
    ) -> Result<&'a crate::ChannelState, DomainError> {
        let Some(channel_id) = self.channel_names.get(name) else {
            return Err(DomainError::SecretUnavailable);
        };
        if !self.channels.contains_key(channel_id) {
            return Err(DomainError::InvariantViolation);
        }
        self.channel_seen_by(session.user_id, *channel_id)
            .ok_or(DomainError::SecretUnavailable)
    }

    /// The channel of that name, if the session is in it.
    pub(super) fn occupied_channel<'a>(
        &'a self,
        session: &SessionState,
        name: &ChannelName,
    ) -> Result<&'a crate::ChannelState, DomainError> {
        let channel = self.privacy_safe_channel(session, name)?;
        if !channel.memberships.contains_key(&session.user_id) {
            return Err(DomainError::Forbidden);
        }
        Ok(channel)
    }

    pub(super) fn require_channel_role(
        &self,
        session: &SessionState,
        name: &ChannelName,
        required: Role,
    ) -> Result<(), DomainError> {
        let channel = self.privacy_safe_channel(session, name)?;
        let Some(role) = channel.role_of(session.user_id) else {
            return Err(DomainError::Forbidden);
        };
        if role < required {
            return Err(DomainError::Forbidden);
        }
        Ok(())
    }

    pub(super) fn authorize_topic_change(
        &self,
        session: &SessionState,
        name: &ChannelName,
    ) -> Result<(), DomainError> {
        let channel = self.privacy_safe_channel(session, name)?;
        let Some(role) = channel.role_of(session.user_id) else {
            return Err(DomainError::Forbidden);
        };
        if effective_mask(channel, session, true) {
            return Err(DomainError::Forbidden);
        }
        if channel.modes.topic_protected && role < Role::HalfOperator {
            return Err(DomainError::Forbidden);
        }
        Ok(())
    }

    pub(super) fn authorize_channel_message(
        &self,
        sender: &SessionState,
        name: &ChannelName,
    ) -> Result<(), DomainError> {
        let channel = self.privacy_safe_channel(sender, name)?;
        let Some(role) = channel.role_of(sender.user_id) else {
            return Err(DomainError::Forbidden);
        };
        if channel.admin_quarantined
            || effective_mask(channel, sender, true)
            || (channel.modes.moderated && role < Role::Voice)
        {
            return Err(DomainError::Forbidden);
        }
        Ok(())
    }

    pub(super) fn authorize_direct_message(
        &self,
        sender: &SessionState,
        nickname: &Nickname,
        now: UtcSecond,
    ) -> Result<(), DomainError> {
        let Some(target_user) = self.nicknames.get(nickname) else {
            return Err(DomainError::NotFound);
        };
        let Some(target) = self.sessions.get(target_user) else {
            return Err(DomainError::InvariantViolation);
        };
        if !self.session_authority_available(*target_user) {
            return Err(DomainError::NotFound);
        }
        let Some(target_account) = target.account_id else {
            return Ok(());
        };
        if !self.accounts.contains_key(&target_account) {
            return Err(DomainError::InvariantViolation);
        }
        let accepted = match sender.account_id {
            Some(sender_account) => self.accepts(target_account, sender_account, now),
            None => self.accepts_guests(target_account, now),
        };
        if accepted {
            Ok(())
        } else {
            Err(DomainError::Forbidden)
        }
    }

    /// Whether a session may read the history of a channel now.
    ///
    /// It gets `SecretUnavailable` if the channel does not exist or is hidden from it, `Forbidden`
    /// if it is not in the channel, and `BadState` if the channel keeps no messages or an operator
    /// has closed it.
    pub fn authorize_history(
        &self,
        session: &SessionState,
        channel_id: ChannelInstanceId,
    ) -> Result<(), DomainError> {
        let channel = self
            .channel_seen_by(session.user_id, channel_id)
            .ok_or(DomainError::SecretUnavailable)?;
        if !channel.memberships.contains_key(&session.user_id) {
            return Err(DomainError::Forbidden);
        }
        if channel.history == HistoryPolicy::Off || channel.admin_quarantined {
            return Err(DomainError::BadState);
        }
        Ok(())
    }
}
