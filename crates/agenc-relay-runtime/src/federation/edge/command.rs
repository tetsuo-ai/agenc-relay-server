//! The commands of an edge's clients.
//!
//! The coordinator carries them out, so a client gets the same answers on every relay. The edge
//! sends it the line as it came and answers only a few questions itself.

use agenc_relay_client_wire::{
    CapabilityState, ParsedMessage, PostRegistrationCommandKind, RegisteredCommandKind, WireMessage,
};
use agenc_relay_domain::DomainError;
use agenc_relay_types::Nickname;
use zeroize::Zeroizing;

use super::request::{self, PendingKind};
use super::{EdgeFederation, Phase, history};
use crate::RuntimeError;
use crate::command_convert::information_query;
use crate::connection::ConnectionGeneration;
use crate::federation::codec::operations::{ClientCommand, FederatedOperation};
use crate::query_render::{LusersForm, information_frames, render_user_modes};
use crate::state_core::StateCoreContext;

/// What became of a command.
pub(crate) enum Routed {
    /// The coordinator is asked.
    Forwarded,
    /// The edge has the answer itself.
    Answered {
        /// The client's line.
        message: Box<ParsedMessage>,
        /// The lines of the answer.
        lines: Vec<WireMessage>,
    },
    /// Neither the edge has an answer, nor can the coordinator be asked.
    Refused {
        /// The client's line.
        message: Box<ParsedMessage>,
        /// The reason.
        error: DomainError,
    },
}

/// A line for the coordinator and what else its answer depends on.
pub(crate) struct Question<'a> {
    pub(crate) line: Zeroizing<String>,
    pub(crate) capabilities: &'a CapabilityState,
    /// Whether the line counts against the rates of the client.
    pub(crate) is_charged: bool,
    /// How many of its channel keys the edge lets through.
    pub(crate) channel_keys: u16,
    /// Where an answer of several pages goes on.
    pub(crate) cursor: Option<[u8; 32]>,
}

/// Whether the edge has the answer to a command: it knows the modes of the client and all that is
/// said about a relay itself. It answers these also without a link to the coordinator.
pub(crate) fn is_answered_here(kind: RegisteredCommandKind, message: &ParsedMessage) -> bool {
    is_own_mode_query(message)
        || matches!(
            kind,
            RegisteredCommandKind::Public(PostRegistrationCommandKind::LocalInformation(_))
        )
}

fn is_own_mode_query(message: &ParsedMessage) -> bool {
    message.command() == "MODE"
        && matches!(message.parameters(), [target] if Nickname::parse(target).is_ok())
}

/// The coordinator's record of a read has no room for tags, and they change nothing.
fn without_tags(line: Zeroizing<String>) -> Zeroizing<String> {
    match line.split_once(' ') {
        Some((_tags, rest)) if line.starts_with('@') => Zeroizing::new(rest.to_owned()),
        _ => line,
    }
}

impl EdgeFederation {
    /// Whether the next command of a client has to wait, because an earlier one is not answered yet
    /// or because the coordinator still works for this connection. Without a link nothing but an
    /// answer is worth waiting for.
    pub(crate) fn is_working(&self, generation: ConnectionGeneration) -> bool {
        let is_active = self.phase == Phase::Active;
        let mut requests = self.pending.with(generation);
        let is_awaited = requests.any(|(_, request)| match request.kind {
            PendingKind::Command { .. } | PendingKind::History { .. } => true,
            PendingKind::Login { .. } => false,
            _ => is_active,
        });
        let origin = self.origins.get(&generation);
        let is_declared = origin.is_none_or(|origin| !origin.awaits_update(self.link()));
        is_awaited || (is_active && !is_declared)
    }

    /// Answers a command or sends it to the coordinator.
    pub(crate) fn send_command(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        kind: RegisteredCommandKind,
        message: Box<ParsedMessage>,
        capabilities: &CapabilityState,
        channel_keys: u16,
    ) -> Routed {
        if is_answered_here(kind, &message) {
            return match self.own_answer(context, generation, kind, &message) {
                Ok(lines) => Routed::Answered { message, lines },
                Err(error) => Routed::Refused { message, error },
            };
        }
        let Ok(line) = message.to_line() else {
            let error = DomainError::InvariantViolation;
            return Routed::Refused { message, error };
        };
        let question = Question {
            line,
            capabilities,
            is_charged: true,
            channel_keys,
            cursor: None,
        };
        match self.ask(context, generation, message, question) {
            Ok(()) => Routed::Forwarded,
            Err((message, error)) => Routed::Refused { message, error },
        }
    }

    /// Sends a question of a client. Its answer, or the next part of it, belongs to `message`.
    pub(crate) fn ask(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: Box<ParsedMessage>,
        question: Question<'_>,
    ) -> Result<(), (Box<ParsedMessage>, DomainError)> {
        let mut command = match self.command_of(generation, question) {
            Ok(command) => command,
            Err(error) => return Err((message, error)),
        };
        if message.command() == "CHATHISTORY" {
            command.line = without_tags(command.line);
            return history::ask(self, context, generation, message, command);
        }
        let command = FederatedOperation::Command(command);
        let Ok(prepared) = request::prepare_request(self, context, generation, &command) else {
            return Err((message, DomainError::InvariantViolation));
        };
        let kind = PendingKind::Command { message };
        request::register_request(self, context, generation, prepared, kind);
        Ok(())
    }

    fn command_of(
        &self,
        generation: ConnectionGeneration,
        question: Question<'_>,
    ) -> Result<ClientCommand, DomainError> {
        if self.phase != Phase::Active {
            return Err(DomainError::ServerBusy);
        }
        let origin = self.origins.get(&generation);
        let (session_id, _) = origin
            .and_then(|origin| origin.session)
            .ok_or(DomainError::RegistrationRequired)?;
        Ok(ClientCommand {
            session_id,
            line: question.line,
            capabilities: question.capabilities.enabled_names().join(" "),
            charged: question.is_charged,
            channel_keys: question.channel_keys,
            cursor: question.cursor,
        })
    }

    fn own_answer(
        &self,
        context: &StateCoreContext,
        generation: ConnectionGeneration,
        kind: RegisteredCommandKind,
        message: &ParsedMessage,
    ) -> Result<Vec<WireMessage>, DomainError> {
        let origin = self.origins.get(&generation);
        let session = origin
            .and_then(|origin| origin.session)
            .and_then(|(_, user)| self.replica.session(user))
            .ok_or(DomainError::RegistrationRequired)?;
        let nickname = session.nickname.presentation();
        let failed = |_: RuntimeError| DomainError::InvariantViolation;
        if let RegisteredCommandKind::Public(PostRegistrationCommandKind::LocalInformation(query)) =
            kind
        {
            let query = information_query(query);
            return information_frames(context, nickname, query, LusersForm::Static)
                .map_err(failed);
        }
        let [target] = message.parameters() else {
            return Err(DomainError::InvalidArgument);
        };
        if session.nickname != Nickname::parse(target)? {
            return Err(DomainError::Forbidden);
        }
        render_user_modes(context.server_prefix(), nickname).map_err(failed)
    }
}
