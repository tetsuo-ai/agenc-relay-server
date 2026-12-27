//! What the owner of a channel decides about it.

use agenc_relay_types::{AccountId, ChannelInstanceId, Revision, UserId};

use super::channel_modes::{register_channel_roles, unregister_channel_roles};
use super::mutation::Mutation;
use super::{DomainEvent, PlanDecision};
use crate::{ChannelCommand, DomainError, DomainState, PersistencePolicy, Principal, Role};

pub(super) fn channel_command_id(command: ChannelCommand) -> ChannelInstanceId {
    match command {
        ChannelCommand::Register(channel_id)
        | ChannelCommand::Unregister(channel_id)
        | ChannelCommand::History(channel_id, _)
        | ChannelCommand::HistoryDefault(channel_id) => channel_id,
    }
}

pub(super) fn validate_channel_setting(
    state: &DomainState,
    user_id: UserId,
    account_id: AccountId,
    command: ChannelCommand,
) -> Result<(), DomainError> {
    let channel_id = channel_command_id(command);
    let channel = state
        .channel_seen_by(user_id, channel_id)
        .ok_or(DomainError::SecretUnavailable)?;
    if channel.role_of(user_id) != Some(Role::Owner) {
        return Err(DomainError::Forbidden);
    }
    match command {
        ChannelCommand::Register(_) => {
            if channel.persistence != PersistencePolicy::Ephemeral
                || channel.creator != Principal::Account(account_id)
            {
                return Err(DomainError::BadState);
            }
        }
        ChannelCommand::Unregister(_) => {
            if channel.persistence != PersistencePolicy::Registered {
                return Err(DomainError::BadState);
            }
        }
        ChannelCommand::History(_, history) => {
            if !history.is_allowed_for(channel) {
                return Err(DomainError::BadState);
            }
        }
        ChannelCommand::HistoryDefault(_) => return Err(DomainError::BadState),
    }
    Ok(())
}

impl DomainState {
    pub(super) fn plan_channel(
        &self,
        user_id: UserId,
        principal: Principal,
        command: ChannelCommand,
    ) -> Result<PlanDecision, DomainError> {
        let account_id = principal
            .account_id()
            .ok_or(DomainError::RegistrationRequired)?;
        let channel_id = channel_command_id(command);
        validate_channel_setting(self, user_id, account_id, command)?;
        let recipients = self.channel_recipients(channel_id)?;
        let mut events = vec![DomainEvent::ChannelPolicyChanged(channel_id)];
        if matches!(command, ChannelCommand::Register(_)) {
            // All sessions of an account get its highest role.
            events.push(DomainEvent::ChannelModesChanged(channel_id));
        }
        self.command_plan(vec![Mutation::ChannelSetting(command)], events, recipients)
    }

    pub(super) fn apply_channel_setting(&mut self, command: ChannelCommand, revision: Revision) {
        let Some(channel) = self.channels.get_mut(&channel_command_id(command)) else {
            return;
        };
        match command {
            ChannelCommand::Register(_) => register_channel_roles(channel),
            ChannelCommand::Unregister(_) => unregister_channel_roles(channel),
            ChannelCommand::History(_, history) => channel.history = history,
            ChannelCommand::HistoryDefault(_) => return,
        }
        channel.revision = revision;
    }
}
