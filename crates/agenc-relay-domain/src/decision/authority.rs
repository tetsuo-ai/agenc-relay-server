//! Who may do what.

use agenc_relay_types::{AccountId, ChannelInstanceId, Revision, UserId, UtcSecond};

use super::masks::effective_mask;
use super::settings::history_setting_is_allowed;
use crate::command::CanonicalCommandData;
use crate::{
    CanonicalCommand, ChannelNameValue, CommandEnvelope, DomainError, DomainState, HistoryPolicy,
    MessageKind, ModeCommand, NicknameValue, Principal, Role, SessionState, Visibility,
};

/// Why a command is not authorized.
pub struct AuthorizationFailure {
    error: DomainError,
    silent: bool,
}

impl AuthorizationFailure {
    /// Returns the closed public-safe failure.
    #[must_use]
    pub const fn error(&self) -> DomainError {
        self.error
    }

    /// Reports whether NOTICE semantics suppress an automatic reply.
    #[must_use]
    pub const fn is_silent(&self) -> bool {
        self.silent
    }
}

/// A canonical command proven against the current session fence.
pub struct AuthorizedCommand {
    pub(super) user_id: UserId,
    pub(super) principal: Principal,
    pub(super) expected_state_revision: Revision,
    pub(super) command: CanonicalCommand,
}

impl AuthorizedCommand {
    /// Discards the authorization proof and returns the canonical command.
    /// The caller must authorize it again before planning at another revision.
    #[must_use]
    pub fn into_command(self) -> CanonicalCommand {
        self.command
    }

    /// Borrows the canonical command.
    #[must_use]
    pub const fn command(&self) -> &CanonicalCommand {
        &self.command
    }

    /// Returns the exact live user authority.
    #[must_use]
    pub const fn user_id(&self) -> UserId {
        self.user_id
    }

    /// Returns account or guest authority without conversion.
    #[must_use]
    pub const fn principal(&self) -> Principal {
        self.principal
    }
}

fn command_is_silent(command: &CanonicalCommand) -> bool {
    matches!(command.data(), CanonicalCommandData::Message(message) if message.kind() == MessageKind::Notice)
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
    /// Validates session fences and authorization. What the command costs is for the runtime to
    /// charge.
    pub fn authorize(
        &self,
        envelope: CommandEnvelope,
    ) -> Result<AuthorizedCommand, AuthorizationFailure> {
        let silent = command_is_silent(envelope.command());
        match self.authorize_inner(&envelope) {
            Ok(principal) => Ok(AuthorizedCommand {
                user_id: envelope.user_id(),
                principal,
                expected_state_revision: envelope.expected_state_revision(),
                command: envelope.into_command(),
            }),
            Err(error) => Err(AuthorizationFailure { error, silent }),
        }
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
            CanonicalCommandData::Message(_) => Ok(()),
            CanonicalCommandData::Chathistory(channel_id, _) => {
                self.authorize_history(session, *channel_id)
            }
            _ => Ok(()),
        }
    }

    pub(super) fn privacy_safe_channel<'a>(
        &'a self,
        session: &SessionState,
        name: &ChannelNameValue,
    ) -> Result<&'a crate::ChannelState, DomainError> {
        let Some(channel_id) = self.channel_names.get(name) else {
            return Err(DomainError::SecretUnavailable);
        };
        if !self.channels.contains_key(channel_id) {
            return Err(DomainError::InvariantViolation);
        }
        self.channel_seen_by(session.user_id, *channel_id)
    }

    /// A channel as one user sees it: a hidden channel is absent for everyone
    /// outside it.
    pub(super) fn channel_seen_by(
        &self,
        user_id: UserId,
        channel_id: ChannelInstanceId,
    ) -> Result<&crate::ChannelState, DomainError> {
        self.channels
            .get(&channel_id)
            .filter(|channel| {
                channel.visibility == Visibility::Listed
                    || channel.memberships.contains_key(&user_id)
            })
            .ok_or(DomainError::SecretUnavailable)
    }

    /// The channel of that name, when the session is in it.
    pub(super) fn occupied_channel<'a>(
        &'a self,
        session: &SessionState,
        name: &ChannelNameValue,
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
        name: &ChannelNameValue,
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
        name: &ChannelNameValue,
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
        name: &ChannelNameValue,
        _kind: MessageKind,
    ) -> Result<(), DomainError> {
        let channel = self.privacy_safe_channel(sender, name)?;
        let Some(role) = channel.role_of(sender.user_id) else {
            return Err(DomainError::Forbidden);
        };
        if effective_mask(channel, sender, true) {
            return Err(DomainError::Forbidden);
        }
        if channel.modes.moderated && role < Role::Voice {
            return Err(DomainError::Forbidden);
        }
        Ok(())
    }

    pub(super) fn authorize_direct_message(
        &self,
        sender: &SessionState,
        nickname: &NicknameValue,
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

    /// Checks that a session may read the retained history of a channel now.
    ///
    /// # Errors
    ///
    /// Returns `SecretUnavailable` for a channel that is absent or hidden from
    /// the session, `Forbidden` for a session outside the channel and
    /// `BadState` for a channel without history or one that an operator has closed.
    pub fn authorize_history(
        &self,
        session: &SessionState,
        channel_id: ChannelInstanceId,
    ) -> Result<(), DomainError> {
        let channel = self.channel_seen_by(session.user_id, channel_id)?;
        if !channel.memberships.contains_key(&session.user_id) {
            return Err(DomainError::Forbidden);
        }
        if channel.history == HistoryPolicy::Off || channel.admin_quarantined {
            return Err(DomainError::BadState);
        }
        if !history_setting_is_allowed(channel, channel.history) {
            return Err(DomainError::BadState);
        }
        Ok(())
    }
}
