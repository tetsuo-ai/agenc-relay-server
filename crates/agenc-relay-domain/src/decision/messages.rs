//! Messages: who gets them, and which targets do not take them.

use agenc_relay_types::{ChannelInstanceId, MessageId, UserId, UtcMillisecond, UtcSecond};

use super::mutation::Mutation;
use super::requests::{ExternalInputs, contains_duplicate};
use super::{DomainEvent, PlanDecision, PlanParts, RecipientSet, TargetFailure};
use crate::command::MessageTarget;
use crate::{DomainCommandKind, DomainError, DomainState, MessageKind, SessionState};

/// One immutable message route resolved at the command revision.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ResolvedMessageTarget {
    /// One immutable channel creation.
    Channel(ChannelInstanceId),
    /// One live user identity, unaffected by later nickname reuse.
    User(UserId),
}

/// One accepted target and its independently derived recipient set.
pub struct MessageRoute {
    message_id: MessageId,
    target: ResolvedMessageTarget,
    recipients: RecipientSet,
    accepted_at: UtcMillisecond,
}

impl MessageRoute {
    /// Returns the immutable message identity allocated after policy acceptance.
    #[must_use]
    pub const fn message_id(&self) -> MessageId {
        self.message_id
    }

    /// Returns the target identity resolved at the command revision.
    #[must_use]
    pub const fn target(&self) -> ResolvedMessageTarget {
        self.target
    }

    /// Borrows the exact logical recipients for this target.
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

/// Complete content and routing data for one accepted message command.
pub struct MessageBatch {
    kind: MessageKind,
    sender: UserId,
    body: Option<crate::MessageText>,
    routes: Vec<MessageRoute>,
}

impl MessageBatch {
    /// Returns ordinary, silent, or tag-only routing behavior.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        self.kind
    }

    /// Returns the immutable sending user.
    #[must_use]
    pub const fn sender(&self) -> UserId {
        self.sender
    }

    /// Borrows validated plaintext when the command carries it.
    #[must_use]
    pub fn body(&self) -> Option<&str> {
        self.body.as_ref().map(crate::MessageText::as_str)
    }

    /// Borrows accepted routes in canonical target order.
    #[must_use]
    pub fn routes(&self) -> &[MessageRoute] {
        &self.routes
    }
}

struct ResolvedMessageRoute {
    target: ResolvedMessageTarget,
    recipients: RecipientSet,
}

pub(super) fn is_target_policy_failure(error: DomainError) -> bool {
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
            match self.authorize_message_target(sender, target, message, now) {
                Ok(()) => accepted.push(self.resolve_message_target(target)?),
                Err(error) if is_target_policy_failure(error) => {
                    failures.push(TargetFailure::message(index, target, error)?);
                }
                Err(error) => return Err(error),
            }
        }
        accepted.sort_by_key(|route| route.target);
        Ok((accepted, failures))
    }

    fn authorize_message_target(
        &self,
        sender: &SessionState,
        target: &MessageTarget,
        message: &crate::MessageCommand,
        now: UtcSecond,
    ) -> Result<(), DomainError> {
        if let MessageTarget::Channel(name) = target
            && self
                .channel_names
                .get(name)
                .is_some_and(|channel_id| self.channel_is_quarantined(*channel_id))
        {
            return Err(DomainError::Forbidden);
        }
        match target {
            MessageTarget::Channel(name) => {
                self.authorize_channel_message(sender, name, message.kind())
            }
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
        if inputs.message_ids.len() != message.targets().len()
            || contains_duplicate(&inputs.message_ids)
        {
            return Err(DomainError::ExternalInputMismatch);
        }
        let kind = match message.kind() {
            MessageKind::Privmsg => DomainCommandKind::Privmsg,
            MessageKind::Notice => DomainCommandKind::Notice,
            MessageKind::Tagmsg => DomainCommandKind::Tagmsg,
        };
        if resolved_routes.is_empty() {
            return self.rejected_plan(kind, failures, message.kind() == MessageKind::Notice);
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
