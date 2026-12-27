//! Messages: who gets them, and which targets do not take them.

use agenc_relay_types::{ChannelInstanceId, MessageId, UserId, UtcMillisecond, UtcSecond};

use super::mutation::Mutation;
use super::requests::{ExternalInputs, contains_duplicate};
use super::{DomainEvent, PlanDecision, PlanParts, RecipientSet, TargetFailure, rejected_plan};
use crate::command::MessageTarget;
use crate::{DomainError, DomainState, MessageKind, SessionState};

/// Whom a target of a message names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolvedMessageTarget {
    /// A channel.
    Channel(ChannelInstanceId),
    /// A person, whatever name they take afterwards.
    User(UserId),
}

/// A target that takes the message, and who gets it there.
pub struct MessageRoute {
    message_id: MessageId,
    target: ResolvedMessageTarget,
    recipients: RecipientSet,
    accepted_at: UtcMillisecond,
}

impl MessageRoute {
    /// The ID of the message at this target.
    #[must_use]
    pub const fn message_id(&self) -> MessageId {
        self.message_id
    }

    /// Whom the target names.
    #[must_use]
    pub const fn target(&self) -> ResolvedMessageTarget {
        self.target
    }

    /// Who gets the message.
    #[must_use]
    pub const fn recipients(&self) -> &RecipientSet {
        &self.recipients
    }

    /// The time of the message. In a channel it is never earlier than that of the message before,
    /// even if the clock was set back.
    #[must_use]
    pub const fn accepted_at(&self) -> UtcMillisecond {
        self.accepted_at
    }
}

/// A message with its targets.
pub struct MessageBatch {
    kind: MessageKind,
    sender: UserId,
    body: Option<crate::MessageText>,
    routes: Vec<MessageRoute>,
}

impl MessageBatch {
    /// What kind of message it is.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Who sends it.
    #[must_use]
    pub const fn sender(&self) -> UserId {
        self.sender
    }

    /// The text, if it has one.
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        self.body.as_ref().map(crate::MessageText::as_str)
    }

    /// The targets that take the message: channels first, and all in the order of their names.
    #[must_use]
    pub fn routes(&self) -> &[MessageRoute] {
        &self.routes
    }
}

struct ResolvedMessageRoute {
    target: ResolvedMessageTarget,
    recipients: RecipientSet,
}

/// Whether a command is refused for one of its targets only, and goes on with the others.
pub(super) fn concerns_one_target(error: DomainError) -> bool {
    matches!(
        error,
        DomainError::NotFound
            | DomainError::SecretUnavailable
            | DomainError::Forbidden
            | DomainError::RegistrationRequired
            | DomainError::LimitExceeded
            | DomainError::BadState
            | DomainError::Banned
            | DomainError::InviteOnly
            | DomainError::WrongKey
            | DomainError::ChannelFull
            | DomainError::TooManyChannels
            | DomainError::EncryptedChannel
            | DomainError::ServerBusy
    )
}

impl DomainState {
    fn resolve_message_targets(
        &self,
        sender: &SessionState,
        message: &crate::MessageCommand,
        now: UtcSecond,
    ) -> Result<(Vec<ResolvedMessageRoute>, Vec<TargetFailure>), DomainError> {
        let mut accepted = Vec::new();
        let mut failures = Vec::new();
        for (index, target) in message.targets().iter().enumerate() {
            match self.authorize_message_target(sender, target, now) {
                Ok(()) => accepted.push(self.resolve_message_target(target)?),
                Err(error) if concerns_one_target(error) => {
                    failures.push(TargetFailure::message(index, target, error)?);
                }
                Err(error) => return Err(error),
            }
        }
        Ok((accepted, failures))
    }

    fn authorize_message_target(
        &self,
        sender: &SessionState,
        target: &MessageTarget,
        now: UtcSecond,
    ) -> Result<(), DomainError> {
        match target {
            MessageTarget::Channel(name) => self.authorize_channel_message(sender, name),
            MessageTarget::User(nickname) => self.authorize_direct_message(sender, nickname, now),
        }
    }

    pub(super) fn plan_message(
        &self,
        user_id: UserId,
        message: crate::MessageCommand,
        inputs: ExternalInputs,
    ) -> Result<PlanDecision, DomainError> {
        let sender = self
            .sessions
            .get(&user_id)
            .ok_or(DomainError::InvariantViolation)?;
        let now = inputs.utc_now.ok_or(DomainError::ExternalInputMismatch)?;
        let (resolved_routes, failures) =
            self.resolve_message_targets(sender, &message, now.second())?;
        if contains_duplicate(&inputs.message_ids) {
            return Err(DomainError::ExternalInputMismatch);
        }
        if resolved_routes.is_empty() {
            return rejected_plan(failures);
        }
        let mut events = Vec::new();
        let mut recipients = RecipientSet::new();
        let mut routes = Vec::new();
        for (resolved, message_id) in resolved_routes.into_iter().zip(inputs.message_ids) {
            events.push(DomainEvent::MessageAccepted(message_id, user_id));
            for recipient in resolved.recipients.iter() {
                recipients.insert(recipient);
            }
            let last_message = match resolved.target {
                ResolvedMessageTarget::Channel(id) => inputs.last_messages.get(&id).copied(),
                ResolvedMessageTarget::User(_) => None,
            };
            routes.push(MessageRoute {
                message_id,
                target: resolved.target,
                recipients: resolved.recipients,
                accepted_at: last_message.map_or(now, |last| last.max(now)),
            });
        }
        recipients.insert(user_id);
        let (message_kind, body) = message.into_kind_and_body();
        self.message_plan(
            events,
            recipients,
            failures,
            MessageBatch {
                kind: message_kind,
                sender: user_id,
                body,
                routes,
            },
        )
    }

    fn resolve_message_target(
        &self,
        target: &MessageTarget,
    ) -> Result<ResolvedMessageRoute, DomainError> {
        let mut recipients = RecipientSet::new();
        let resolved = match target {
            MessageTarget::Channel(name) => {
                let channel_id = self.channel_names.get(name).ok_or(DomainError::NotFound)?;
                let channel = self
                    .channels
                    .get(channel_id)
                    .ok_or(DomainError::InvariantViolation)?;
                for user_id in channel.memberships.keys().copied() {
                    recipients.insert(user_id);
                }
                ResolvedMessageTarget::Channel(*channel_id)
            }
            MessageTarget::User(nickname) => {
                let user_id = *self.nicknames.get(nickname).ok_or(DomainError::NotFound)?;
                recipients.insert(user_id);
                ResolvedMessageTarget::User(user_id)
            }
        };
        Ok(ResolvedMessageRoute {
            target: resolved,
            recipients,
        })
    }

    fn message_plan(
        &self,
        events: Vec<DomainEvent>,
        recipients: RecipientSet,
        failures: Vec<TargetFailure>,
        message_batch: MessageBatch,
    ) -> Result<PlanDecision, DomainError> {
        Ok(PlanDecision::Mutation(self.assemble_plan(PlanParts {
            mutations: vec![Mutation::EventOnly],
            events,
            recipients,
            failures,
            message_batch: Some(message_batch),
        })?))
    }
}
