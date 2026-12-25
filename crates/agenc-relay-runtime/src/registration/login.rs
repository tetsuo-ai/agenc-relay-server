//! Logging in with `AUTHENTICATE`.
//!
//! The wire crate turns the lines of a client into messages and watches their order. The account
//! service judges the messages. An edge has no account service and asks its coordinator. In both
//! cases the answer comes later, and the client may have given up or be gone by then.

use agenc_relay_client_wire::{
    LoginAnswer, RegistrationAction, RegistrationEvent, ReplyKind, SaslAction, SaslNumeric,
    WireMessage, standard_reply,
};
use agenc_relay_config::RegistrationPolicy;
use agenc_relay_types::{LoginMechanism, PublicErrorCode};

use super::line::ClientLine;
use super::{ActionStep, ConnectionState, RegistrationRouter};
use crate::RuntimeError;
use crate::accounts::{AcceptedLogin, Asker, LoginReply, Question};
use crate::admission::BucketKind;
use crate::client_render::description;
use crate::connection::ConnectionGeneration;
use crate::observe::events::AccountRefusalReason;
use crate::observe::metrics::ResultClass;
use crate::state_core::StateCoreContext;

/// A client that is logged in but may not be registered yet.
#[derive(Clone, Copy)]
pub(super) enum Login {
    Here(AcceptedLogin),
    /// An edge only knows how the client has logged in. The coordinator remembers who it is.
    AtCoordinator(LoginMechanism),
}

impl Login {
    /// Whether a device has logged in.
    pub(super) fn is_device(self) -> bool {
        match self {
            Self::Here(login) => login.device.is_some(),
            Self::AtCoordinator(mechanism) => mechanism == LoginMechanism::Device,
        }
    }
}

impl RegistrationRouter {
    /// Does the next step of a login.
    pub(super) fn run_login(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &mut ConnectionState,
        action: SaslAction,
        line: &mut ClientLine,
    ) -> Result<ActionStep, RuntimeError> {
        match action {
            SaslAction::Send(parameter) => {
                let prefix = &self.config.server_prefix;
                let message = WireMessage::new(prefix, "AUTHENTICATE", &[&parameter], None);
                line.say(message.map_err(|_| RuntimeError::InvalidValue)?);
            }
            SaslAction::Numeric(numeric) => {
                if numeric != SaslNumeric::Success {
                    line.record(ResultClass::Rejected);
                }
                line.say(self.login_numeric(state, numeric)?);
            }
            SaslAction::Unavailable => {
                line.record(ResultClass::Busy);
                line.say_all(self.login_unavailable(state)?);
            }
            SaslAction::Ask {
                attempt,
                mechanism,
                first,
                message,
            } => {
                if first {
                    context.login_started();
                }
                // Only a device signs for its connection.
                let connection = context.sessions().connection(generation);
                let channel_binding = connection
                    .filter(|_| mechanism == LoginMechanism::Device)
                    .and_then(|connection| connection.sink().channel_binding());
                let question = Question {
                    mechanism,
                    first,
                    message,
                    server: self.config.server_id,
                    channel_binding,
                };
                if let Err(reason) = self.ask(context, generation, attempt, question) {
                    context.account_request_refused(reason);
                    let answer = LoginAnswer::Unavailable;
                    return state.report(
                        context,
                        RegistrationEvent::LoginAnswered { attempt, answer },
                    );
                }
                let observation = line.hand_over().ok_or(RuntimeError::InvalidValue)?;
                let question = (mechanism, observation);
                state.unanswered_logins.insert(attempt, question);
            }
        }
        Ok(ActionStep::Continue)
    }

    /// Hands a message to the account service, here or at the coordinator. After an error nobody
    /// answers it.
    fn ask(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        attempt: u8,
        question: Question,
    ) -> Result<(), AccountRefusalReason> {
        let creates_account = question.mechanism == LoginMechanism::Create && !question.first;
        if creates_account && !self.may_create_account(context, generation) {
            return Err(AccountRefusalReason::RateLimit);
        }
        if let Some(edge) = self.edge.as_mut() {
            let is_asked = edge.send_login(context, generation, attempt, question);
            return is_asked
                .then_some(())
                .ok_or(AccountRefusalReason::Unavailable);
        }
        let accounts = self.accounts.as_mut();
        let accounts = accounts.ok_or(AccountRefusalReason::Unavailable)?;
        let asker = Asker::Client {
            generation,
            attempt,
        };
        accounts.ask(context, asker, question);
        Ok(())
    }

    /// Where everybody can create an account, each place that clients come from can create only so
    /// many. Accounts for which an invitation is needed are counted by the account service.
    fn may_create_account(
        &self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) -> bool {
        if self.config.policy.registration != RegistrationPolicy::Open {
            return true;
        }
        let source = context.sessions().connection(generation);
        source
            .map(|connection| connection.source_bucket())
            .is_some_and(|source| context.charge(BucketKind::AccountCreation, source))
    }

    /// Passes the questions of edges to the account service, and every answer to whoever asked.
    pub(super) fn answer_logins(&mut self, context: &mut StateCoreContext) {
        while let Some(accounts) = self.accounts.as_mut() {
            if let Some(coordinator) = self.federation.as_mut() {
                for (key, question) in coordinator.take_questions() {
                    accounts.ask(context, Asker::Edge(key), question);
                }
            }
            let replies = accounts.take_replies();
            if replies.is_empty() {
                return;
            }
            for (asker, reply) in replies {
                match (asker, self.federation.as_mut()) {
                    (
                        Asker::Client {
                            generation,
                            attempt,
                        },
                        _,
                    ) => {
                        let (answer, login) = client_answer(reply);
                        self.login_answered(context, generation, attempt, answer, login);
                    }
                    (Asker::Edge(key), Some(coordinator)) => {
                        coordinator.login_answered(context, key, reply);
                    }
                    (Asker::Edge(_), None) => {}
                }
            }
        }
    }

    /// Gives a client the answer to a message. `login` is who the client is if it is accepted. An
    /// edge does not know that.
    pub(super) fn login_answered(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        attempt: u8,
        answer: LoginAnswer,
        login: Option<AcceptedLogin>,
    ) {
        let result = match answer {
            LoginAnswer::Continue(_) | LoginAnswer::Accepted(_) => ResultClass::Ok,
            LoginAnswer::Refused(_) => ResultClass::Rejected,
            LoginAnswer::Unavailable => ResultClass::Busy,
        };
        let question = self
            .connections
            .get_mut(&generation)
            .and_then(|state| state.unanswered_logins.remove(&attempt));
        let Some((mechanism, observation)) = question else {
            return;
        };
        context.complete_command_observation(observation, result);
        let login = login.map_or(Login::AtCoordinator(mechanism), Login::Here);
        let now = context.now().get();
        self.advance(context, generation, |state| {
            let answered = RegistrationEvent::LoginAnswered { attempt, answer };
            let actions = state.registration.event(answered, now)?;
            // The state machine drops an answer that comes too late.
            if actions.iter().any(is_success) {
                state.login = Some(login);
            }
            Ok(actions)
        });
    }

    fn login_numeric(
        &self,
        state: &ConnectionState,
        numeric: SaslNumeric,
    ) -> Result<WireMessage, RuntimeError> {
        let mut offered = state.advertised.capabilities().iter();
        let offered = offered
            .find(|capability| capability.name() == "sasl")
            .and_then(|capability| capability.value())
            .unwrap_or("*");
        let (middle, text): (&[&str], _) = match numeric {
            SaslNumeric::Success => (&[], "SASL authentication successful"),
            SaslNumeric::Failed => (&[], "SASL authentication failed"),
            SaslNumeric::TooLong => (&[], "SASL message too long"),
            SaslNumeric::Aborted => (&[], "SASL authentication aborted"),
            SaslNumeric::Already => (&[], "You have already authenticated using SASL"),
            SaslNumeric::Mechanisms => (&[offered], "are available SASL mechanisms"),
        };
        self.numeric(state, numeric as u16, middle, text)
    }

    /// Only a client that understands standard replies hears why its login fails.
    fn login_unavailable(
        &self,
        state: &ConnectionState,
    ) -> Result<Option<WireMessage>, RuntimeError> {
        if !state.has("standard-replies") {
            return Ok(None);
        }
        standard_reply(
            state.registration.capability_state(),
            &self.config.server_prefix,
            ReplyKind::Fail,
            "AUTHENTICATE",
            PublicErrorCode::UNAVAILABLE,
            &[],
            description("The account service cannot answer now")?,
        )
        .map(Some)
        .map_err(|_| RuntimeError::InvalidValue)
    }
}

/// What the wire crate and the router make of a reply of the account service.
fn client_answer(reply: LoginReply) -> (LoginAnswer, Option<AcceptedLogin>) {
    match reply {
        LoginReply::Continue(message) => (LoginAnswer::Continue(message), None),
        LoginReply::Accepted(login, message) => (LoginAnswer::Accepted(message), Some(login)),
        LoginReply::Refused(message) => (LoginAnswer::Refused(message), None),
        LoginReply::Unavailable => (LoginAnswer::Unavailable, None),
    }
}

const fn is_success(action: &RegistrationAction) -> bool {
    matches!(
        action,
        RegistrationAction::Login(SaslAction::Numeric(SaslNumeric::Success))
    )
}
