//! What the owner of a channel decides about it.

use agenc_relay_types::{AccountId, ChannelInstanceId, Revision, UserId};

use super::authority::require_role;
use super::channel_modes::{has_split_roles, register_channel_roles, unregister_channel_roles};
use super::mutation::Mutation;
use super::{DomainEvent, PlanDecision};
use crate::{
    ChannelCommand, DomainError, DomainState, HistoryPolicy, ModeOperation, PersistencePolicy,
    Principal, Role, Visibility, VisibilityMode,
};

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
            if !history_setting_is_allowed(channel, history) {
                return Err(DomainError::BadState);
            }
        }
        ChannelCommand::HistoryDefault(_) => return Err(DomainError::BadState),
    }
    Ok(())
}

pub(super) fn history_setting_is_allowed(
    channel: &crate::ChannelState,
    history: HistoryPolicy,
) -> bool {
    history == HistoryPolicy::Off
        || (channel.visibility == Visibility::Listed
            && channel.persistence == PersistencePolicy::Registered)
}

pub(super) fn resulting_visibility(
    current: Visibility,
    operation: ModeOperation,
    mode: VisibilityMode,
) -> Visibility {
    match (operation, mode) {
        (ModeOperation::Add, VisibilityMode::Unlisted) => Visibility::Unlisted,
        (ModeOperation::Add, VisibilityMode::Secret) => Visibility::Secret,
        (ModeOperation::Remove, VisibilityMode::Unlisted) if current == Visibility::Unlisted => {
            Visibility::Listed
        }
        (ModeOperation::Remove, VisibilityMode::Secret) if current == Visibility::Secret => {
            Visibility::Listed
        }
        (ModeOperation::Remove, VisibilityMode::Unlisted | VisibilityMode::Secret) => current,
    }
}

pub(super) fn validate_secret_visibility(
    actor_role: Role,
    actor_account: Option<AccountId>,
) -> Result<(), DomainError> {
    if actor_account.is_none() {
        return Err(DomainError::RegistrationRequired);
    }
    require_role(actor_role, Role::Owner)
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
        if matches!(command, ChannelCommand::Register(_))
            && self.channels.get(&channel_id).is_some_and(has_split_roles)
        {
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
