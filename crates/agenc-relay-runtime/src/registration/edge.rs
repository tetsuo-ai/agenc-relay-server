//! The clients of an edge.
//!
//! The coordinator has the accounts, the sessions and the channels. The edge sends it what its
//! clients want and shows them what comes back. It answers only a few questions itself.

use agenc_relay_client_wire::{
    LoginAnswer, ParsedMessage, RegisteredCommandHandoff, RegistrationOutcome, WireMessage,
};
use agenc_relay_domain::DomainError;
use agenc_relay_domain::federation::SessionHideKind;
use zeroize::Zeroizing;

use super::conversations::answer_client;
use super::line::ClientLine;
use super::long_answers::{Rest, send_page};
use super::session::RegistrationCommit;
use super::{ConnectionState, RegistrationRouter};
use crate::RuntimeError;
use crate::channels::{channel_keys_of, charge_channel_keys_by_address};
use crate::client_render::{Unanswered, hides_a_channel, logical_frames, send_logical};
use crate::connection::ConnectionGeneration;
use crate::federation::edge::{
    EdgeAnswer, EdgeCompletion, EdgeFederation, Routed, is_answered_here,
};
use crate::mutation_render::session_end_notice;
use crate::observe::events::AccountRefusalReason;
use crate::observe::metrics::ResultClass;
use crate::query_render::send_or_keep;
use crate::state_core::inbox::CloseReason;
use crate::state_core::session::BoundSession;
use crate::state_core::{CommandObservation, RouteOutcome, StateCoreContext};

impl RegistrationRouter {
    /// Asks the coordinator for a session. The result says why it cannot be asked.
    pub(super) fn ask_for_session(
        &mut self,
        context: &mut StateCoreContext,
        connection: ConnectionGeneration,
        state: &ConnectionState,
        commit: &RegistrationCommit<'_>,
        line: &mut ClientLine,
    ) -> Result<Option<RegistrationOutcome>, RuntimeError> {
        let is_sent = self.edge.as_mut().is_some_and(|edge| {
            edge.open_session(
                context,
                connection,
                commit.event_generation,
                commit.nickname,
                commit.realname,
                state.login.is_some(),
            )
        });
        if is_sent {
            return Ok(None);
        }
        line.record(ResultClass::Busy);
        line.say_all(self.unanswered(state, "USER", Unanswered::NetworkDown)?);
        Ok(Some(RegistrationOutcome::Refused))
    }

    /// Answers a command or sends it to the coordinator. Without a link to the coordinator the
    /// client hears that the network is not available.
    pub(super) fn route_edge_command(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &ConnectionState,
        handoff: RegisteredCommandHandoff,
        observation: CommandObservation,
    ) -> Result<RouteOutcome, RuntimeError> {
        let (kind, message) = handoff.into_parts();
        let (Some(edge), Some(bound)) = (self.edge.as_mut(), state.bound) else {
            context.complete_command_observation(observation, ResultClass::Rejected);
            return Ok(RouteOutcome::Close(CloseReason::Internal));
        };
        if !edge.network_available() && !is_answered_here(kind, &message) {
            context.complete_command_observation(observation, ResultClass::Busy);
            let reason = Unanswered::NetworkDown;
            let refusal = self.unanswered(state, message.command(), reason)?;
            send_logical(context, generation, &message, refusal)?;
            return Ok(RouteOutcome::Continue);
        }
        let session = edge.replica().session(bound.user_id);
        let has_account = session.is_some_and(|session| session.account.is_some());
        // The keys of a guest count by its address, and only this relay knows that.
        let keys = match channel_keys_of(&message) {
            keys if has_account => keys,
            keys => charge_channel_keys_by_address(context, generation, keys)?,
        };
        let capabilities = state.registration.capability_state();
        let message = Box::new(message);
        let routed = edge.send_command(context, generation, kind, message, capabilities, keys);
        let result = match routed {
            Routed::Forwarded => Ok(ResultClass::Ok),
            Routed::Answered { message, lines } => {
                self.answer_here(context, generation, state, message, lines)
            }
            Routed::Refused { message, error } => {
                self.refuse_here(context, generation, state, &message, error)
            }
        };
        let class = *result.as_ref().unwrap_or(&ResultClass::Error);
        context.complete_command_observation(observation, class);
        result.map(|_| RouteOutcome::Continue)
    }

    /// Sends what the edge says itself. A long answer goes out in parts.
    fn answer_here(
        &self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &ConnectionState,
        message: Box<ParsedMessage>,
        lines: Vec<WireMessage>,
    ) -> Result<ResultClass, RuntimeError> {
        match send_or_keep(context, generation, &message, lines) {
            Ok(()) => {
                context.attach_local_join_request(generation, *message);
                Ok(ResultClass::Ok)
            }
            Err(RuntimeError::LimitExceeded | RuntimeError::MemoryExhausted) => self.refuse_here(
                context,
                generation,
                state,
                &message,
                DomainError::ServerBusy,
            ),
            Err(error) => Err(error),
        }
    }

    /// Refuses a command that the coordinator is not asked for.
    fn refuse_here(
        &self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &ConnectionState,
        message: &ParsedMessage,
        error: DomainError,
    ) -> Result<ResultClass, RuntimeError> {
        let lines = self.refusal_lines(state, message, error)?;
        send_logical(context, generation, message, lines)?;
        Ok(match error {
            DomainError::ServerBusy => ResultClass::Busy,
            _ => ResultClass::Rejected,
        })
    }

    /// The answer to a command that is refused as a whole, if it reports errors. There is none if
    /// a relay has failed at the command: its state may be wrong, and the connection has to end.
    fn refusal_lines(
        &self,
        state: &ConnectionState,
        message: &ParsedMessage,
        error: DomainError,
    ) -> Result<Vec<WireMessage>, RuntimeError> {
        if error == DomainError::InvariantViolation {
            return Err(RuntimeError::InvalidValue);
        }
        if !crate::client_render::reports_errors(message.command()) {
            return Ok(Vec::new());
        }
        self.refusal(state, message, error).map(|line| vec![line])
    }

    /// Shows the clients what the coordinator answered.
    pub(super) fn apply_edge_completions(
        &mut self,
        context: &mut StateCoreContext,
        completions: Vec<EdgeCompletion>,
    ) {
        for completion in completions {
            self.apply_edge_completion(context, completion);
        }
    }

    pub(super) fn apply_edge_completion(
        &mut self,
        context: &mut StateCoreContext,
        completion: EdgeCompletion,
    ) {
        match completion {
            EdgeCompletion::LoginAnswered {
                generation,
                attempt,
                answer,
            } => {
                // The coordinator logs what it refuses. Without a link the edge has given up.
                let is_linked = self
                    .edge
                    .as_ref()
                    .is_some_and(EdgeFederation::network_available);
                if answer == LoginAnswer::Unavailable && !is_linked {
                    context.account_request_refused(AccountRefusalReason::Unavailable);
                }
                self.login_answered(context, generation, attempt, answer, None);
            }
            EdgeCompletion::SessionRegistered {
                generation,
                session_id,
                user_id,
                event_generation,
                nickname,
            } => {
                let bound = BoundSession {
                    session_id,
                    user_id,
                };
                self.session_opened(context, generation, bound, nickname, event_generation);
            }
            EdgeCompletion::RegistrationRefused {
                generation,
                event_generation,
                nickname_in_use,
            } => {
                let outcome = if nickname_in_use {
                    RegistrationOutcome::NicknameInUse
                } else {
                    RegistrationOutcome::Refused
                };
                self.end_registration(context, generation, event_generation, outcome);
            }
            EdgeCompletion::RegistrationLost {
                generation,
                event_generation,
            } => {
                if let Some(state) = self.connections.get(&generation) {
                    let reason = self.unanswered(state, "USER", Unanswered::LinkLost);
                    let _sent = context.send_to(generation, reason.unwrap_or_default());
                }
                let outcome = RegistrationOutcome::Refused;
                self.end_registration(context, generation, event_generation, outcome);
            }
            EdgeCompletion::SessionEnded { generation, kind } => {
                self.session_ended(context, generation, kind);
            }
            EdgeCompletion::Answered(answer) => self.show_answer(context, answer, None),
            EdgeCompletion::PartAnswered { answer, next } => {
                self.show_answer(context, answer, Some(next));
            }
            EdgeCompletion::Refused {
                generation,
                message,
                error,
            } => self.show_refusal(context, generation, message, error),
            EdgeCompletion::Unanswered { answer, reason } => {
                self.show_unanswered(context, answer, reason);
            }
            EdgeCompletion::Ready { generation } => self.ready.push_back(generation),
            EdgeCompletion::Resync { generation } => {
                let text = "Network state resynchronization required; reconnect";
                let farewell = self.server_line("ERROR", text).map(Some);
                context.part_with(generation, farewell, CloseReason::Internal);
            }
            EdgeCompletion::ServiceAnswered { request, answer } => {
                answer_client(context, request, answer);
            }
            EdgeCompletion::ServiceNotice { users, notice } if users.is_empty() => {
                self.notify_devices(context, &notice);
            }
            EdgeCompletion::ServiceNotice { users, notice } => {
                // The session of a client that has gone may be among them.
                let _elsewhere = self.notify(context, users, &notice);
            }
        }
    }

    /// The coordinator has opened the session.
    fn session_opened(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        bound: BoundSession,
        nickname: String,
        event_generation: u64,
    ) {
        let Some(state) = self.connections.get_mut(&generation) else {
            return;
        };
        let capabilities = state.registration.capability_state().try_clone();
        let is_bound = capabilities.is_ok_and(|capabilities| {
            let sessions = context.sessions_mut();
            sessions
                .bind_session(generation, bound, capabilities)
                .is_ok()
        });
        if !is_bound {
            return context.close_connection(generation, CloseReason::Internal);
        }
        state.bound = Some(bound);
        state.nickname = Some(nickname);
        if let Some(edge) = self.edge.as_mut() {
            edge.session_bound(generation);
        }
        let outcome = RegistrationOutcome::Registered;
        self.end_registration(context, generation, event_generation, outcome);
    }

    /// The coordinator has ended the session.
    fn session_ended(
        &self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        kind: SessionHideKind,
    ) {
        let state = self.connections.get(&generation);
        let farewell = match state.and_then(|state| state.bound) {
            Some(bound) => session_end_notice(context, bound.user_id, kind),
            None => Ok(None),
        };
        context.part_with(generation, farewell, close_reason(kind));
    }

    /// Tells a client that the coordinator has not carried out its command, or that it has no room for
    /// the rest of an answer that has begun.
    fn show_refusal(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: Box<ParsedMessage>,
        error: DomainError,
    ) {
        let Some(state) = self.connections.get(&generation) else {
            return;
        };
        let has_begun = error == DomainError::ServerBusy && self.has_long_answer(generation);
        let lines = if has_begun {
            self.unanswered(state, message.command(), Unanswered::QueryExpired)
        } else {
            self.refusal_lines(state, &message, error)
        };
        match lines {
            Ok(lines) => {
                let answer = EdgeAnswer {
                    generation,
                    message,
                    lines,
                    backing: Vec::new(),
                };
                self.show_answer(context, answer, None);
            }
            Err(error) => self.abort_long_answer(context, generation, error),
        }
    }

    /// Ends an answer that the coordinator does not give, or not to its end, with the reason.
    fn show_unanswered(
        &mut self,
        context: &mut StateCoreContext,
        mut answer: EdgeAnswer,
        reason: Unanswered,
    ) {
        let Some(state) = self.connections.get(&answer.generation) else {
            return;
        };
        match self.unanswered(state, answer.message.command(), reason) {
            Ok(lines) => {
                answer.lines.extend(lines);
                self.show_answer(context, answer, None);
            }
            Err(error) => self.abort_long_answer(context, answer.generation, error),
        }
    }

    /// Sends an answer of the coordinator, or one part of it. `next` says where the next part
    /// starts.
    fn show_answer(
        &mut self,
        context: &mut StateCoreContext,
        answer: EdgeAnswer,
        next: Option<[u8; 32]>,
    ) {
        let EdgeAnswer {
            generation,
            message,
            lines,
            backing,
        } = answer;
        let shown = if self.has_long_answer(generation) {
            self.send_next_part(context, generation, (message, lines), next)
        } else {
            self.show_first_part(context, generation, (message, lines), next)
        };
        if let Err(error) = shown {
            self.abort_long_answer(context, generation, error);
        }
        drop(backing);
    }

    fn show_first_part(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        (mut message, lines): (Box<ParsedMessage>, Vec<WireMessage>),
        next: Option<[u8; 32]>,
    ) -> Result<(), RuntimeError> {
        let question = match next {
            Some(_) => {
                let line = message.to_line();
                Some(line.map_err(|_| RuntimeError::InvalidValue)?)
            }
            None => question_for_names(&message, &lines),
        };
        if let Some(line) = question {
            if message.command() == "JOIN" {
                let _erased_key = message.take_parameter(1).map(Zeroizing::new);
            }
            let rest = Rest::AtCoordinator { line, cursor: next };
            return self.begin_long_answer(context, generation, (message, lines), rest);
        }
        let hides_a_channel = hides_a_channel(&message, &lines);
        let mut frames = logical_frames(&self.config.server_prefix, &message, lines)?;
        if hides_a_channel {
            context.begin_secret_floor(generation);
            match context.hold_secret_floor(generation, frames) {
                Ok(()) => return Ok(()),
                Err(due) => frames = due,
            }
        }
        send_page(context, generation, frames)
    }
}

/// The line that asks for the names after a JOIN: in every channel whose topic the client hears,
/// because those are the ones that it has joined.
fn question_for_names(message: &ParsedMessage, lines: &[WireMessage]) -> Option<Zeroizing<String>> {
    let joined: Vec<&str> = lines
        .iter()
        .filter(|line| matches!(line.command(), "331" | "332"))
        .filter_map(|line| line.middle().get(1).map(String::as_str))
        .collect();
    let has_joined = message.command() == "JOIN" && !joined.is_empty();
    has_joined.then(|| Zeroizing::new(format!("NAMES {}", joined.join(","))))
}

/// Why a connection closes whose session the coordinator has ended.
const fn close_reason(kind: SessionHideKind) -> CloseReason {
    match kind {
        SessionHideKind::OperatorRemoved => CloseReason::EndedByOperator,
        // The coordinator has not heard of this edge for too long.
        SessionHideKind::OriginExpired => CloseReason::Internal,
        SessionHideKind::ClientQuit
        | SessionHideKind::TransportLost
        | SessionHideKind::AccountDeleted
        | SessionHideKind::SecurityFenced
        | SessionHideKind::SessionReplaced => CloseReason::SessionEnded,
    }
}
