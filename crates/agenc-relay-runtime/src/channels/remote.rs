//! Commands of the clients of an edge. The coordinator plans them like those of its own clients.
//! The edge has counted them as commands, and it gets the lines of the answer.

use agenc_relay_client_wire::{
    CapabilityState, FramedLine, ParsedMessage, PostRegistrationCommandKind,
    RegisteredCommandHandoff, RegisteredCommandKind, WireMessage, parse_message,
};
use agenc_relay_domain::{
    CanonicalCommand, CanonicalCommandView, DomainError, HistoryQuery, MutationPlan, PlanDecision,
    QueryPlan,
};
use agenc_relay_types::ChannelInstanceId;

use super::convert_command;
use super::history::admit_history;
use super::keys::{ChannelKeys, KeyWork};
use super::plan::{
    Metered, PlannedCommand, SessionCommandError, TypedCommand, plan_session_command,
};
use crate::RuntimeError;
use crate::client_render::{Asker, refusal, refusals};
use crate::state_core::StateCoreContext;
use crate::state_core::session::BoundSession;
use crate::sync::Arc;

/// A command that an edge has passed on for one of its clients.
pub(crate) struct RemoteCommand {
    pub(crate) bound: BoundSession,
    kind: RegisteredCommandKind,
    message: ParsedMessage,
    capabilities: CapabilityState,
    /// The name of the edge.
    relay: Arc<str>,
    metered: Metered,
}

/// What a command comes to.
pub(crate) enum RemoteOutcome {
    /// It asks for something.
    Query(QueryPlan),
    /// It asks for the history of a channel.
    History(ChannelInstanceId, HistoryQuery),
    /// The work on its keys comes first.
    Wait(Box<RemoteKeys>),
    Decided(RemoteDecision),
}

/// A command that is decided.
pub(crate) enum RemoteDecision {
    /// It changes nothing, and these lines say why.
    Refused(Vec<WireMessage>),
    /// It changes something.
    Change(Box<RemoteChange>),
}

/// A change that a command makes, and the command as it is to be shown.
pub(crate) struct RemoteChange {
    pub(crate) plan: MutationPlan,
    pub(crate) command: CanonicalCommand,
}

/// The work on the keys of a command, and the command as it is to be shown.
pub(crate) struct RemoteKeys {
    pub(crate) work: KeyWork,
    command: CanonicalCommand,
}

impl RemoteCommand {
    /// Reads the line of a client that has the capabilities with these names.
    pub(crate) fn read(
        bound: BoundSession,
        line: &str,
        capabilities: &str,
        relay: Arc<str>,
        metered: Metered,
    ) -> Result<Self, DomainError> {
        let line = FramedLine::new(line).map_err(|_| DomainError::InvalidArgument)?;
        let message = parse_message(line).map_err(|_| DomainError::InvalidArgument)?;
        let message = message.ok_or(DomainError::InvalidArgument)?;
        let command =
            RegisteredCommandHandoff::read(message).map_err(|_| DomainError::InvalidArgument)?;
        let (kind, message) = command.into_parts();
        Ok(Self {
            bound,
            kind,
            message,
            capabilities: CapabilityState::with_enabled(capabilities)
                .map_err(|_| DomainError::InvalidArgument)?,
            relay,
            metered,
        })
    }

    /// Who gets the answer.
    pub(crate) fn asker(&self) -> Asker<'_> {
        Asker {
            user: self.bound.user_id,
            relay: &self.relay,
            capabilities: &self.capabilities,
            request: &self.message,
        }
    }

    /// Whether the command is a CHATHISTORY.
    pub(crate) const fn reads_history(&self) -> bool {
        matches!(
            self.kind,
            RegisteredCommandKind::Public(PostRegistrationCommandKind::ChatHistory(_))
        )
    }

    /// The tags that a message carries to those who get it.
    pub(crate) fn client_tags(&self) -> Vec<(String, String)> {
        self.message.client_only_tags()
    }

    const fn typed(&self) -> TypedCommand<'_> {
        TypedCommand {
            kind: self.kind,
            message: &self.message,
        }
    }

    /// Plans the command in the current state.
    pub(crate) fn plan(
        &mut self,
        context: &mut StateCoreContext,
        keys: &ChannelKeys,
    ) -> Result<RemoteOutcome, RuntimeError> {
        match self.outcome(context, keys) {
            Ok(outcome) => Ok(outcome),
            Err(error) => self.refused(context, error).map(RemoteOutcome::Decided),
        }
    }

    fn outcome(
        &mut self,
        context: &mut StateCoreContext,
        keys: &ChannelKeys,
    ) -> Result<RemoteOutcome, SessionCommandError> {
        let typed = self.typed();
        let command = convert_command(context, self.bound, typed)?;
        if let CanonicalCommandView::Chathistory(channel, query) = command.view() {
            admit_history(context, self.bound, &self.capabilities, command)?;
            return Ok(RemoteOutcome::History(channel, query));
        }
        match plan_session_command(context, self.bound, command, Some(typed), self.metered)? {
            PlannedCommand::Ready(PlanDecision::Query(plan)) => Ok(RemoteOutcome::Query(plan)),
            PlannedCommand::Ready(decision) => {
                let command = typed.convert(context)?;
                let decision = self.decided(context, decision, command)?;
                Ok(RemoteOutcome::Decided(decision))
            }
            PlannedCommand::Crypto(plan) => {
                let message = &mut self.message;
                let (work, command) = KeyWork::prepare(context, self.bound, message, *plan, keys)?;
                Ok(RemoteOutcome::Wait(Box::new(RemoteKeys { work, command })))
            }
        }
    }

    /// Plans the command once the work on its keys is done.
    pub(crate) fn finish(
        &self,
        context: &StateCoreContext,
        keys: RemoteKeys,
    ) -> Result<RemoteDecision, RuntimeError> {
        match keys.work.finish(context) {
            Ok(decision) => self.decided(context, decision, keys.command),
            Err(error) => self.refused(context, error),
        }
    }

    fn decided(
        &self,
        context: &StateCoreContext,
        decision: PlanDecision,
        command: CanonicalCommand,
    ) -> Result<RemoteDecision, RuntimeError> {
        match decision {
            PlanDecision::Mutation(plan) => {
                let change = RemoteChange { plan, command };
                Ok(RemoteDecision::Change(Box::new(change)))
            }
            PlanDecision::Rejected(plan) => {
                refusals(context, self.asker(), &plan).map(RemoteDecision::Refused)
            }
            PlanDecision::Query(_) | PlanDecision::NeedsExternal(_) => {
                Err(RuntimeError::InvalidValue)
            }
        }
    }

    /// The answer to a command that is refused as a whole.
    pub(crate) fn refused(
        &self,
        context: &StateCoreContext,
        error: SessionCommandError,
    ) -> Result<RemoteDecision, RuntimeError> {
        let lines = match error {
            SessionCommandError::Internal(error) => return Err(error),
            SessionCommandError::Public { silent: true, .. } => Vec::new(),
            SessionCommandError::Public { error, .. } => {
                vec![refusal(context, self.asker(), error, None)?]
            }
        };
        Ok(RemoteDecision::Refused(lines))
    }
}
