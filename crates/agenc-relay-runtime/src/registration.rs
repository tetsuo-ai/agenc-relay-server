//! The clients of this node: their lines, their registration and their sessions.
//!
//! The wire crate has the state machine of a connection, which says what has to be done. This
//! module does it. The commands of a registered client go to the command executor or, on an edge,
//! to the coordinator.

mod capabilities;
mod conversations;
mod edge;
mod held_lines;
mod invitations;
mod line;
mod login;
pub(crate) mod long_answers;
pub(crate) mod session;
#[cfg(test)]
mod tests;
mod welcome;

use std::collections::{BTreeMap, VecDeque};

use agenc_relay_client_support::endpoint::encode_base64url;
use agenc_relay_client_wire::{
    AccessTokenPolicy, CapError, CapRequestReply, CapabilityProfile, ConnectionEnd,
    KEEPALIVE_IDLE_MILLIS, KEEPALIVE_PONG_MILLIS, ParsedMessage, REGISTRATION_TIMEOUT_MILLIS,
    RegisteredCommandHandoff, RegistrationAction, RegistrationError, RegistrationEvent,
    RegistrationGrammarError, RegistrationPhase, RegistrationState, WireMessage, numeric_reply,
};
use agenc_relay_domain::federation::EdgeReplica;
use agenc_relay_domain::{DomainError, NicknameValue};
use agenc_relay_storage::{StorageError, StoragePort};
use agenc_relay_types::{LoginMechanism, MonotonicTick, NetworkId, ServerId, UserId};
use subtle::ConstantTimeEq as _;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use self::capabilities::ClientCapabilities;
#[cfg(test)]
pub(crate) use self::capabilities::core_capabilities;
use self::held_lines::{HeldLines, ReceivedLine};
use self::line::ClientLine;
use self::login::Login;
use self::long_answers::LongAnswer;
use self::session::{LostSessions, PendingClosure, PendingRegistration, RegistrationCommit};
use crate::RuntimeError;
use crate::accounts::{AccountService, AccountServiceConfig};
use crate::bridge::crypto::CryptoJobOutput;
use crate::bridge::{CryptoCompletionMessage, StorageReadCompletionMessage};
use crate::channels::RegisteredCommandExecutor;
use crate::client_render::Unanswered;
use crate::connection::{ConnectionGeneration, ServiceRequest};
use crate::conversations::{CONVERSATION_FIGURES, ConversationService};
use crate::federation::FederationInbound;
use crate::federation::coordinator::{
    CoordinatorRestoreRefusal, FederationCoordinator, RestoreContext,
};
use crate::federation::edge::{EdgeFederation, EdgeRestoreRefusal};
use crate::federation::link::LinkHandle;
use crate::observe::metrics::ResultClass;
use crate::runtime_config::{AccountRuntimePolicy, RuntimeConfigSnapshot};
use crate::state_core::durable::KeyDeriver;
use crate::state_core::inbox::{CloseReason, MaintenanceEvent};
use crate::state_core::session::BoundSession;
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};
use crate::state_core::{
    AdminCoreFailure, AdminCoreResult, CommandObservation, CommandRouter, PeerLinks, RouteOutcome,
    StagedOrigin, StateCoreContext,
};
use crate::sync::Arc;

const MAX_PENDING_ACTIONS: usize = 64;

/// What the router has to know about its node.
pub(crate) struct RegistrationConfig {
    pub(crate) network_id: NetworkId,
    pub(crate) server_id: ServerId,
    /// The name of the node. It is the prefix of its own lines.
    pub(crate) server_prefix: String,
    /// The name of the network.
    pub(crate) display_name: Arc<str>,
    /// Who may register, and who may create an account.
    pub(crate) policy: AccountRuntimePolicy,
    /// What clients have to send with `PASS`, if anything.
    pub(crate) access_token: Option<Zeroizing<[u8; 32]>>,
    /// Whether the network keeps the history of channels.
    pub(crate) has_history: bool,
}

/// A nickname that a client has asked for before it has a session.
struct NicknameLease {
    generation: u64,
    nickname: NicknameValue,
}

/// What the router knows about one connection.
struct ConnectionState {
    registration: RegistrationState,
    /// How many lines of the client have run. The number of a line names its answer.
    lines: u64,
    /// What the relay offered when the connection was opened.
    advertised: Arc<CapabilityProfile>,
    lease: Option<NicknameLease>,
    login: Option<Login>,
    /// The lines that wait for the account service, by the attempt to log in that they belong to.
    unanswered_logins: BTreeMap<u8, (LoginMechanism, CommandObservation)>,
    bound: Option<BoundSession>,
    nickname: Option<String>,
    /// Why the registration has closed the connection.
    end: Option<ConnectionEnd>,
    deadline: DeadlineState,
    allow_guests: bool,
    long_answer: Option<LongAnswer>,
    held: HeldLines,
}

impl ConnectionState {
    /// Fixes how a line is answered, before anything can refuse it. Only a
    /// registered client has labelled answers.
    fn address_answer(&mut self, message: &mut ParsedMessage) {
        self.lines = self.lines.saturating_add(1);
        let with_label = self.bound.is_some() && self.has("labeled-response");
        message.address_answer(self.lines, with_label);
    }

    /// Whether the client asked for this capability and got it.
    fn has(&self, capability: &str) -> bool {
        self.registration.capability_state().enabled(capability)
    }

    /// Tells the state machine what happened. The result is what has to be done next.
    fn report(
        &mut self,
        context: &StateCoreContext,
        event: RegistrationEvent,
    ) -> Result<ActionStep, RuntimeError> {
        self.registration
            .event(event, context.now().get())
            .map(ActionStep::FollowUp)
            .map_err(|_| RuntimeError::InvalidValue)
    }
}

/// What a connection is given time for.
#[derive(Clone, Copy, Eq, PartialEq)]
enum DeadlineState {
    Registration,
    Idle,
    Pong,
    None,
}

/// The router of every client connection.
pub(crate) struct RegistrationRouter {
    config: RegistrationConfig,
    advertised: ClientCapabilities,
    /// Only the node that keeps the accounts has these two.
    accounts: Option<AccountService>,
    conversations: Option<ConversationService>,
    commands: RegisteredCommandExecutor,
    connections: BTreeMap<ConnectionGeneration, ConnectionState>,
    /// The clients whose next line may be able to run.
    ready: VecDeque<ConnectionGeneration>,
    leases: BTreeMap<NicknameValue, ConnectionGeneration>,
    pending_registrations: BTreeMap<ConnectionGeneration, PendingRegistration>,
    pending_closures: Vec<PendingClosure>,
    lost_sessions: LostSessions,
    /// Whether there may be invitations that have run out.
    has_old_invitations: bool,
    federation: Option<Box<FederationCoordinator>>,
    edge: Option<EdgeFederation>,
}

impl RegistrationRouter {
    pub(crate) fn new(
        config: RegistrationConfig,
        accounts: Option<AccountServiceConfig>,
        commands: RegisteredCommandExecutor,
    ) -> Result<Self, RuntimeError> {
        let conversations = accounts
            .is_some()
            .then(|| ConversationService::new(config.network_id))
            .transpose()?;
        let accounts = accounts
            .map(|accounts| AccountService::new(config.network_id, config.policy, accounts))
            .transpose()?;
        Ok(Self {
            advertised: ClientCapabilities::new(config.has_history)?,
            config,
            accounts,
            conversations,
            commands,
            connections: BTreeMap::new(),
            ready: VecDeque::new(),
            leases: BTreeMap::new(),
            pending_registrations: BTreeMap::new(),
            pending_closures: Vec::new(),
            lost_sessions: LostSessions::none(),
            has_old_invitations: false,
            federation: None,
            edge: None,
        })
    }

    /// Reads back what an edge stored about its clients and its coordinator.
    pub(crate) fn restore_edge(
        &mut self,
        port: &StoragePort,
        keys: &KeyDeriver,
    ) -> Result<(), EdgeRestoreRefusal> {
        self.edge
            .as_mut()
            .map_or(Ok(()), |edge| edge.restore(port, keys))
    }

    /// Reads back what a coordinator stored about its edges.
    pub(crate) fn restore_coordinator(
        &mut self,
        port: &StoragePort,
        keys: &KeyDeriver,
        context: RestoreContext<'_>,
    ) -> Result<(), CoordinatorRestoreRefusal> {
        self.federation.as_mut().map_or(Ok(()), |coordinator| {
            coordinator.restore(port, keys, context)
        })
    }

    /// Makes the node an edge: sessions, commands and queries go to the coordinator, and this
    /// router shows its clients what comes back.
    #[must_use]
    pub(crate) fn with_edge(mut self, edge: EdgeFederation) -> Self {
        self.edge = Some(edge);
        self
    }

    /// Makes the node a coordinator that serves edges.
    #[must_use]
    pub(crate) fn with_federation(mut self, coordinator: FederationCoordinator) -> Self {
        self.federation = Some(Box::new(coordinator));
        self
    }

    fn access_policy(&self) -> AccessTokenPolicy {
        if self.config.access_token.is_some() {
            AccessTokenPolicy::RequireConfiguredToken
        } else {
            AccessTokenPolicy::IgnoreCompatibilityPass
        }
    }

    fn route_message(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        let Some(mut state) = self.connections.remove(&generation) else {
            context.complete_command_observation(observation, ResultClass::Error);
            return RouteOutcome::Close(CloseReason::Internal);
        };
        let received = ReceivedLine {
            message,
            observation,
        };
        let outcome = self.take_line(context, generation, &mut state, received);
        self.put_back(context, generation, state, outcome);
        outcome
    }

    /// Puts a connection back after a step. The router forgets it when its transport has ended,
    /// so that a session that it has is closed then.
    fn put_back(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        mut state: ConnectionState,
        outcome: RouteOutcome,
    ) {
        if matches!(outcome, RouteOutcome::Close(_)) {
            self.release_lease(generation, &mut state);
        }
        refresh_deadline(context, generation, &mut state, outcome);
        self.connections.insert(generation, state);
    }

    /// Goes on with a connection after something else than a line of its client.
    fn advance(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        step: impl FnOnce(&mut ConnectionState) -> Result<Vec<RegistrationAction>, RegistrationError>,
    ) {
        let Some(mut state) = self.connections.remove(&generation) else {
            return;
        };
        let outcome = match step(&mut state) {
            Ok(actions) => {
                self.drive_actions(context, generation, &mut state, actions, ClientLine::none())
            }
            Err(_) => RouteOutcome::Close(CloseReason::Internal),
        };
        self.put_back(context, generation, state, outcome);
        if let RouteOutcome::Close(reason) = outcome {
            context.close_connection(generation, reason);
        }
    }

    /// Runs one line until it is answered or has a new owner. One that is not admitted is refused.
    fn run_line(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &mut ConnectionState,
        received: ReceivedLine,
        is_admitted: bool,
    ) -> RouteOutcome {
        let ReceivedLine {
            mut message,
            observation,
        } = received;
        state.address_answer(&mut message);
        let mut line = ClientLine::new(&message, observation);
        let command = message.command().to_owned();
        if !is_admitted {
            line.record(ResultClass::Busy);
            let refusal = || self.refusal(state, &message, DomainError::ServerBusy);
            return refuse_line(context, generation, line, &command, refusal);
        }
        let now = context.now().get();
        if state.registration.has_outstanding_ping()
            && let Some(heard_at) = requests_heard_at(context, generation)
        {
            state.registration.heard_from(heard_at);
        }
        match state.registration.message(message, now, &state.advertised) {
            Ok(actions) => self.drive_actions(context, generation, state, actions, line),
            Err(error) => {
                line.record(ResultClass::Rejected);
                let refusal = || self.registration_refusal(state, &command, error);
                refuse_line(context, generation, line, &command, refusal)
            }
        }
    }

    /// The time that a connection has been given for something is over. While the relay works for a
    /// client, the `PONG` may be behind lines that have not been read yet.
    fn deadline_passed(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        kind: TimerKind,
    ) {
        let is_current = self
            .connections
            .get(&generation)
            .is_some_and(|state| deadline_matches(state.deadline, kind));
        if !is_current {
            return;
        }
        let ping = match kind {
            TimerKind::Ping => context.random::<16>().ok(),
            _ => None,
        };
        let ping = ping.map(|token| encode_base64url(&token));
        let now = context.now().get();
        let heard_at = if self.works_for(context, generation) {
            Some(now)
        } else {
            requests_heard_at(context, generation)
        };
        self.advance(context, generation, |state| {
            if let Some(heard_at) = heard_at {
                state.registration.heard_from(heard_at);
            }
            state.registration.tick(now, ping.as_deref())
        });
    }

    fn drive_actions(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &mut ConnectionState,
        actions: Vec<RegistrationAction>,
        mut line: ClientLine,
    ) -> RouteOutcome {
        let applied = self
            .apply_actions(context, generation, state, actions, &mut line)
            .and_then(|outcome| match outcome {
                RouteOutcome::Continue => line.finish(context, generation).map(|()| outcome),
                RouteOutcome::Close(_) => Ok(outcome),
            });
        let outcome = applied.unwrap_or_else(|error| {
            line.record(ResultClass::Error);
            RouteOutcome::Close(CloseReason::of_failure(error))
        });
        line.close(context, generation);
        outcome
    }

    fn apply_actions(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &mut ConnectionState,
        actions: Vec<RegistrationAction>,
        line: &mut ClientLine,
    ) -> Result<RouteOutcome, RuntimeError> {
        if let Some(bound) = state.bound {
            let capabilities = state.registration.capability_state();
            context
                .sessions_mut()
                .refresh_capabilities(generation, bound, capabilities)?;
            state.allow_requests(context, generation);
        }
        let mut pending: VecDeque<RegistrationAction> = actions.into();
        while let Some(action) = pending.pop_front() {
            if pending.len() >= MAX_PENDING_ACTIONS {
                return Err(RuntimeError::InvalidValue);
            }
            match self.apply_action(context, generation, state, action, line)? {
                ActionStep::Continue => {}
                ActionStep::FollowUp(actions) => {
                    if pending.len().saturating_add(actions.len()) > MAX_PENDING_ACTIONS {
                        return Err(RuntimeError::InvalidValue);
                    }
                    pending.extend(actions);
                }
                ActionStep::Close(reason) => return Ok(RouteOutcome::Close(reason)),
            }
        }
        Ok(RouteOutcome::Continue)
    }

    fn apply_action(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &mut ConnectionState,
        action: RegistrationAction,
        line: &mut ClientLine,
    ) -> Result<ActionStep, RuntimeError> {
        match action {
            RegistrationAction::CapabilityLs { tokens, multiline } => {
                line.say_all(self.capability_lines(state, "LS", multiline, &tokens)?);
            }
            RegistrationAction::CapabilityRequest(CapRequestReply::Ack(tokens)) => {
                line.say_all(self.capability_lines(state, "ACK", false, &tokens)?);
            }
            RegistrationAction::CapabilityRequest(CapRequestReply::Nak(tokens)) => {
                line.record(ResultClass::Rejected);
                line.say_all(self.capability_lines(state, "NAK", false, &tokens)?);
            }
            RegistrationAction::CapabilityList { tokens } => {
                line.say_all(self.capability_lines(state, "LIST", false, &tokens)?);
            }
            RegistrationAction::ReserveNickname {
                generation: lease,
                nickname,
            } => {
                return self.reserve_nickname(context, generation, state, lease, &nickname, line);
            }
            RegistrationAction::CancelNicknameReservation { generation: lease }
            | RegistrationAction::ReleaseNickname { generation: lease } => {
                self.release_matching_lease(generation, state, lease);
            }
            RegistrationAction::ReplaceNickname {
                generation: lease,
                previous_generation,
                nickname,
            } => {
                self.release_matching_lease(generation, state, previous_generation);
                return self.reserve_nickname(context, generation, state, lease, &nickname, line);
            }
            RegistrationAction::CheckAccessToken {
                generation: token_generation,
                token,
            } => {
                let configured = self.config.access_token.as_ref();
                let accepted = configured
                    .is_some_and(|configured| configured.as_slice().ct_eq(token.expose()).into());
                let checked = RegistrationEvent::AccessTokenChecked {
                    generation: token_generation,
                    accepted,
                };
                return state.report(context, checked);
            }
            RegistrationAction::Login(action) => {
                return self.run_login(context, generation, state, action, line);
            }
            RegistrationAction::CommitRegistration {
                generation: event_generation,
                nickname,
                realname,
                ..
            } => {
                let commit = RegistrationCommit {
                    event_generation,
                    nickname: &nickname,
                    realname: &realname,
                };
                return self.commit_registration(context, generation, state, commit, line);
            }
            RegistrationAction::WelcomeBurst => {
                // From now on the nickname belongs to the session.
                self.release_lease(generation, state);
                self.welcome(context, generation, state)?;
            }
            RegistrationAction::ForwardRegisteredCommand(handoff) => {
                let observation = line.hand_over().ok_or(RuntimeError::InvalidValue)?;
                return self
                    .run_command(context, generation, state, handoff, observation)
                    .map(ActionStep::from);
            }
            RegistrationAction::NicknameInUse(nickname) => {
                line.record(ResultClass::Rejected);
                line.say(self.numeric(state, 433, &[&nickname], "Nickname is already in use")?);
            }
            RegistrationAction::NicknameErroneous(nickname) => {
                line.record(ResultClass::Rejected);
                line.say(self.numeric(state, 432, &[&nickname], "Erroneous nickname")?);
            }
            RegistrationAction::NotRegistered => {
                line.record(ResultClass::Rejected);
                line.say(self.numeric(state, 451, &[], "You have not registered")?);
            }
            RegistrationAction::AlreadyRegistered => {
                line.record(ResultClass::Rejected);
                line.say(self.numeric(state, 462, &[], "You may not reregister")?);
            }
            RegistrationAction::Pong(token) => line.say(self.server_line("PONG", &token)?),
            RegistrationAction::Ping(token) => line.say(self.server_line("PING", &token)?),
            RegistrationAction::Close(end) => {
                if end == ConnectionEnd::WrongAccessToken {
                    line.record(ResultClass::Rejected);
                    line.say(self.numeric(state, 464, &[], "Password incorrect")?);
                }
                line.say(self.server_line("ERROR", end.reason())?);
                let reason = CloseReason::of_end(&end);
                state.end = Some(end);
                return Ok(ActionStep::Close(reason));
            }
        }
        Ok(ActionStep::Continue)
    }

    /// Runs one command of a registered client, on an edge with the help of
    /// the coordinator.
    fn run_command(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        state: &mut ConnectionState,
        handoff: RegisteredCommandHandoff,
        observation: CommandObservation,
    ) -> Result<RouteOutcome, RuntimeError> {
        if self.edge.is_some() {
            return self.route_edge_command(context, generation, state, handoff, observation);
        }
        self.commands.route_registered(
            context,
            generation,
            state.bound,
            state.registration.capability_state(),
            &mut state.nickname,
            handoff,
            observation,
        )
    }

    /// The line that refuses a command as a whole.
    fn refusal(
        &self,
        state: &ConnectionState,
        message: &ParsedMessage,
        error: DomainError,
    ) -> Result<WireMessage, RuntimeError> {
        crate::client_render::failure_frame(
            state.registration.capability_state(),
            &self.config.server_prefix,
            self.target(state),
            message,
            error,
            None,
        )
    }

    /// The line that says why a command has no answer, if the command reports errors.
    fn unanswered(
        &self,
        state: &ConnectionState,
        command: &str,
        reason: Unanswered,
    ) -> Result<Vec<WireMessage>, RuntimeError> {
        let capabilities = state.registration.capability_state();
        let prefix = &self.config.server_prefix;
        reason.lines(capabilities, prefix, self.target(state), command)
    }

    fn numeric(
        &self,
        state: &ConnectionState,
        code: u16,
        middle: &[&str],
        description: &str,
    ) -> Result<WireMessage, RuntimeError> {
        let prefix = &self.config.server_prefix;
        numeric_reply(prefix, code, self.target(state), middle, Some(description))
            .map_err(|_| RuntimeError::InvalidValue)
    }

    fn server_line(&self, command: &str, text: &str) -> Result<WireMessage, RuntimeError> {
        WireMessage::new(&self.config.server_prefix, command, &[], Some(text))
            .map_err(|_| RuntimeError::InvalidValue)
    }

    /// The refusal of a line that no command came of.
    fn registration_refusal(
        &self,
        state: &ConnectionState,
        command: &str,
        error: RegistrationError,
    ) -> Result<WireMessage, RuntimeError> {
        let error = match error {
            RegistrationError::InvalidNickname => {
                return self.numeric(state, 432, &["*"], "Erroneous nickname");
            }
            RegistrationError::Grammar(error) => error,
            RegistrationError::Capability(CapError::Overflow | CapError::AllocationFailed)
            | RegistrationError::Overflow
            | RegistrationError::AllocationFailed => RegistrationGrammarError::AllocationFailed,
            RegistrationError::InvalidCommand
            | RegistrationError::InvalidRegistrationField
            | RegistrationError::Capability(_) => RegistrationGrammarError::InvalidArgument,
        };
        crate::client_render::grammar_failure(
            state.registration.capability_state(),
            &self.config.server_prefix,
            self.target(state),
            command,
            error,
        )
    }

    /// The nickname that a reply is addressed to. An edge knows the current
    /// one from the coordinator.
    fn target<'a>(&'a self, state: &'a ConnectionState) -> &'a str {
        let session = self
            .edge
            .as_ref()
            .zip(state.bound)
            .and_then(|(edge, bound)| edge.replica().session(bound.user_id));
        if let Some(session) = session {
            return session.nickname.presentation();
        }
        let leased = || Some(state.lease.as_ref()?.nickname.presentation());
        state.nickname.as_deref().or_else(leased).unwrap_or("*")
    }

    /// The timers of the parts that this router consists of: the response floor, the long answers,
    /// the federation, the accounts and the encrypted chats.
    fn owned_timer_fired(&mut self, context: &mut StateCoreContext, entry: TimerEntry) -> bool {
        if entry.kind == TimerKind::ConversationSweep {
            self.serve(context, ConversationService::timer_fired);
            return true;
        }
        if entry.kind == TimerKind::ExpiredRows {
            if let Some(accounts) = self.accounts.as_mut() {
                accounts.timer_fired(context);
            }
            return true;
        }
        self.secret_floor_timer(context, entry)
            || self.long_answer_timer(context, entry)
            || self
                .federation
                .as_mut()
                .is_some_and(|federation| federation.timer_fired(context, entry))
    }

    /// Publishes one floored concealment response. The next line of its
    /// client can run then.
    fn secret_floor_timer(&mut self, context: &mut StateCoreContext, entry: TimerEntry) -> bool {
        if entry.kind != TimerKind::SecretChannelFloor {
            return false;
        }
        let TimedId::Connection(generation) = entry.id else {
            return false;
        };
        match context.release_secret_floor(generation) {
            Ok(true) => self.ready.push_back(generation),
            Ok(false) => {}
            Err(_) => context.abandon_connection(generation, RuntimeError::MemoryExhausted),
        }
        true
    }

    fn run_timer(&mut self, context: &mut StateCoreContext, entry: TimerEntry) {
        if self.owned_timer_fired(context, entry) {
            return;
        }
        match self.commands.timer_fired(context, entry) {
            Ok(true) => return,
            Err((generation, error)) => return context.abandon_connection(generation, error),
            Ok(false) => {}
        }
        if let TimedId::Connection(generation) = entry.id {
            self.deadline_passed(context, generation, entry.kind);
        }
    }

    /// Refuses what a client of this node staged in a batch that storage did
    /// not take: its registration or its command.
    fn refuse_staged(&mut self, context: &mut StateCoreContext, origin: StagedOrigin) {
        let (generation, frames) = origin.into_rejection();
        self.ready.push_back(generation);
        if self.reject_pending_registration(context, generation) || frames.is_empty() {
            return;
        }
        if context.send_to(generation, frames).is_err() {
            context.abandon_connection(generation, RuntimeError::MemoryExhausted);
        }
    }
}

impl CommandRouter for RegistrationRouter {
    fn startup(&mut self, context: &mut StateCoreContext) {
        if let Some(accounts) = self.accounts.as_mut() {
            accounts.startup(context);
        }
        self.serve(context, ConversationService::startup);
        if let Some(federation) = self.federation.as_mut() {
            federation.startup(context);
        }
        self.find_lost_sessions(context);
        self.remove_suspended(context);
        self.retry_session_closes(context);
    }

    fn begin_shutdown(&mut self, _context: &mut StateCoreContext) {
        if let Some(edge) = self.edge.as_mut() {
            edge.begin_shutdown();
        }
    }

    fn route(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        message: ParsedMessage,
        observation: CommandObservation,
    ) -> RouteOutcome {
        let outcome = self.route_message(context, generation, message, observation);
        self.answer_logins(context);
        self.drain_local_join_seeds(context);
        self.run_held_lines(context);
        outcome
    }

    fn has_lines_of(&self, context: &StateCoreContext, generation: ConnectionGeneration) -> bool {
        self.works_for(context, generation)
    }

    fn connection_opened(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        let opened = context.sessions().connection(generation).and_then(|entry| {
            let registration = self.config.policy.registration;
            let advertised = self.advertised.offer(entry.purpose(), registration)?;
            let elapsed = entry.sink().registration_elapsed_millis();
            let (started, deadline) = registration_window(context.now(), elapsed)?;
            let registration = RegistrationState::new(started, self.access_policy()).ok()?;
            Some((advertised, registration, deadline))
        });
        let Some((advertised, registration, deadline)) = opened else {
            return context.close_connection(generation, CloseReason::Internal);
        };
        let scheduled = context.timers_mut().schedule(
            deadline,
            TimerKind::RegistrationDeadline,
            TimedId::Connection(generation),
        );
        if scheduled.is_err() {
            return context.close_connection(generation, CloseReason::Internal);
        }
        self.connections.insert(
            generation,
            ConnectionState {
                registration,
                lines: 0,
                advertised,
                lease: None,
                login: None,
                unanswered_logins: BTreeMap::new(),
                bound: None,
                nickname: None,
                end: None,
                deadline: DeadlineState::Registration,
                allow_guests: self.config.policy.allow_guests,
                long_answer: None,
                held: HeldLines::default(),
            },
        );
        if let Some(edge) = self.edge.as_mut() {
            edge.connection_opened(context, generation);
        }
    }

    fn connection_closed(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        _reason: CloseReason,
    ) {
        context.close_local_join_seed(generation);
        self.commands.connection_closed(context, generation);
        let Some(mut state) = self.connections.remove(&generation) else {
            return;
        };
        state.held.abandon(context);
        for (_, observation) in std::mem::take(&mut state.unanswered_logins).into_values() {
            context.complete_command_observation(observation, ResultClass::Closed);
        }
        cancel_connection_timers(context, generation);
        let _ended = state
            .registration
            .event(RegistrationEvent::TransportClosed, context.now().get());
        self.release_lease(generation, &mut state);
        let reason = state.end.as_ref().map(ConnectionEnd::reason);
        let reason = reason.unwrap_or("connection closed");
        if let Some(edge) = self.edge.as_mut() {
            edge.connection_closed(context, generation, reason);
        } else if let Some(bound) = state.bound {
            self.queue_session_close(context, bound, reason);
        }
    }

    fn crypto_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: CryptoCompletionMessage<CryptoJobOutput>,
    ) {
        let job = message.job_id;
        let accounts = self.accounts.as_mut().filter(|owner| owner.owns_job(job));
        let conversations = self.conversations.as_ref();
        let federation = self.federation.as_mut();
        if let Some(accounts) = accounts {
            accounts.crypto_completed(context, message);
        } else if conversations.is_some_and(|owner| owner.owns_job(job)) {
            self.serve(context, |conversations, context| {
                conversations.crypto_completed(context, message);
            });
        } else if let Some(federation) = federation.filter(|owner| owner.owns_crypto_job(job)) {
            federation.crypto_completed(context, message);
        } else if let Err((generation, error)) = self.commands.crypto_completed(context, message) {
            context.abandon_connection(generation, error);
        }
        self.answer_logins(context);
        self.drain_local_join_seeds(context);
        self.run_held_lines(context);
    }

    fn storage_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: StorageReadCompletionMessage,
    ) {
        let read = message.read_id;
        let accounts = self.accounts.as_mut().filter(|owner| owner.owns_read(read));
        let conversations = self.conversations.as_ref();
        let federation = self.federation.as_mut();
        if let Some(accounts) = accounts {
            accounts.storage_read_completed(context, message);
        } else if conversations.is_some_and(|owner| owner.owns_read(read)) {
            self.serve(context, |conversations, context| {
                conversations.storage_read_completed(context, message);
            });
        } else if let Some(federation) = federation.filter(|owner| owner.owns_storage_read(read)) {
            federation.storage_read_completed(context, message);
        } else if self.commands.owns_history_read(read)
            && let Err((generation, error)) = self.commands.history_read_completed(context, message)
        {
            context.abandon_connection(generation, error);
        }
        // Now there is room for a read that had to wait.
        if let Some(federation) = self.federation.as_mut() {
            federation.resume_traffic(context);
        }
        self.commands.read_history(context);
        self.answer_logins(context);
        self.run_held_lines(context);
    }

    fn timer_fired(&mut self, context: &mut StateCoreContext, entry: TimerEntry) {
        self.run_timer(context, entry);
        self.answer_logins(context);
        self.run_held_lines(context);
    }

    fn batch_rejected(
        &mut self,
        context: &mut StateCoreContext,
        origin: Option<StagedOrigin>,
        error: StorageError,
    ) {
        if let Some(accounts) = self.accounts.as_mut() {
            accounts.batch_rejected(context);
        }
        self.serve(context, |conversations, context| {
            conversations.batch_rejected(context, error);
        });
        context.discard_local_join_seeds();
        self.lost_sessions.end_fewer();
        if let Some(federation) = self.federation.as_mut() {
            federation.batch_rejected(context);
        }
        if let Some(edge) = self.edge.as_mut() {
            edge.batch_rejected(context);
        }
        if let Some(origin) = origin {
            self.refuse_staged(context, origin);
        }
        self.answer_logins(context);
    }

    fn batch_applied(&mut self, context: &mut StateCoreContext) {
        if let Some(accounts) = self.accounts.as_mut() {
            accounts.batch_applied();
        }
        self.serve(context, ConversationService::batch_applied);
        self.lost_sessions.end_more();
        self.finish_registrations(context);
        self.retry_session_closes(context);
        if let Some(federation) = self.federation.as_mut() {
            federation.batch_applied(context);
        }
        if let Some(edge) = self.edge.as_mut() {
            let completions = edge.batch_applied(context);
            self.apply_edge_completions(context, completions);
        }
        self.answer_logins(context);
        self.drain_local_join_seeds(context);
    }

    fn batch_settled(&mut self, context: &mut StateCoreContext) {
        self.retry_session_closes(context);
        // An operator may have closed a channel.
        self.send_notices(context);
        self.run_held_lines(context);
        // Nobody waits for this, so everybody else comes first.
        self.forget_invitations(context);
        if let Some(accounts) = self.accounts.as_mut() {
            accounts.sweep(context);
        }
    }

    fn requested(&mut self, context: &mut StateCoreContext, request: ServiceRequest) {
        self.ask_service(context, request);
    }

    fn has_work(&self, context: &StateCoreContext) -> bool {
        let conversations = self.conversations.as_ref();
        conversations.is_some_and(|conversations| conversations.has_work(context))
    }

    fn work(&mut self, context: &mut StateCoreContext) {
        self.serve(context, ConversationService::work);
    }

    fn link_queue_bytes(&self) -> [u64; 2] {
        let coordinator = self.edge.as_ref().and_then(EdgeFederation::queue);
        let edges = self.federation.as_deref().into_iter();
        let links = edges.flat_map(FederationCoordinator::queues);
        links
            .chain(coordinator)
            .fold([0; 2], |[bytes, capacity], link| {
                [
                    bytes.saturating_add(link.queued_bytes()),
                    capacity.saturating_add(link.capacity_bytes()),
                ]
            })
    }

    fn conversation_stats(&self, context: &StateCoreContext) -> [u64; CONVERSATION_FIGURES] {
        let conversations = self.conversations.as_ref();
        conversations.map_or([0; CONVERSATION_FIGURES], |conversations| {
            conversations.figures(context)
        })
    }

    fn config_reloaded(
        &mut self,
        _context: &mut StateCoreContext,
        snapshot: &RuntimeConfigSnapshot,
    ) {
        self.config.display_name = snapshot.display_name();
        self.config.policy = snapshot.account_policy();
        if let Some(accounts) = self.accounts.as_mut() {
            accounts.set_policy(snapshot.account_policy());
        }
    }

    fn reload_ready(&self) -> bool {
        self.federation
            .as_deref()
            .is_none_or(FederationCoordinator::reload_ready)
            && self.edge.as_ref().is_none_or(EdgeFederation::reload_ready)
            && self.pending_registrations.is_empty()
            && self.commands.reload_ready()
    }

    fn maintenance(&mut self, context: &mut StateCoreContext, event: MaintenanceEvent) {
        self.retry_session_closes(context);
        if let Some(coordinator) = self.federation.as_mut() {
            if event == MaintenanceEvent::Hour {
                coordinator.sweep(context);
            } else {
                coordinator.continue_work(context);
            }
        }
        self.answer_logins(context);
        self.run_held_lines(context);
        self.has_old_invitations |= event == MaintenanceEvent::Minute;
        self.forget_invitations(context);
    }

    fn federation_inbound(&mut self, context: &mut StateCoreContext, message: FederationInbound) {
        if let Some(edge) = self.edge.as_mut() {
            let completions = edge.take_in(context, message);
            self.apply_edge_completions(context, completions);
        } else if let Some(federation) = self.federation.as_mut() {
            if let Some(call) = federation.take_in(context, message) {
                return self.serve_edge(context, call);
            }
            self.answer_logins(context);
        }
        self.run_held_lines(context);
    }

    fn edge_replica(&self) -> Option<&EdgeReplica> {
        self.edge.as_ref().map(EdgeFederation::replica)
    }

    fn has_federation_work(&self) -> bool {
        self.edge.as_ref().is_some_and(EdgeFederation::has_work)
            || self
                .federation
                .as_deref()
                .is_some_and(FederationCoordinator::has_work)
    }

    fn takes_link_messages(&self) -> bool {
        !self.edge.as_ref().is_some_and(EdgeFederation::has_work)
            && self
                .federation
                .as_deref()
                .is_none_or(FederationCoordinator::takes_messages)
    }

    fn links_without_room(&self) -> Vec<LinkHandle> {
        if let Some(edge) = &self.edge {
            return edge.link_without_room().into_iter().collect();
        }
        self.federation
            .as_deref()
            .map_or_else(Vec::new, FederationCoordinator::links_without_room)
    }

    fn continue_federation(&mut self, context: &mut StateCoreContext) {
        if let Some(edge) = self.edge.as_mut() {
            let completions = edge.continue_work(context);
            self.apply_edge_completions(context, completions);
        } else if let Some(federation) = self.federation.as_mut() {
            federation.continue_work(context);
            self.answer_logins(context);
        }
        self.run_held_lines(context);
    }

    fn has_idle_work(&self) -> bool {
        self.edge
            .as_ref()
            .is_some_and(EdgeFederation::has_idle_work)
            || self
                .federation
                .as_deref()
                .is_some_and(FederationCoordinator::has_idle_work)
    }

    fn continue_idle_work(&mut self, context: &mut StateCoreContext) {
        if let Some(edge) = self.edge.as_mut() {
            edge.continue_idle_work(context);
        } else if let Some(federation) = self.federation.as_mut() {
            federation.continue_idle_work(context);
        }
    }

    fn federation_stats(&self) -> Option<[u64; 6]> {
        if let Some(edge) = &self.edge {
            return Some(edge.federation_stats());
        }
        self.federation
            .as_deref()
            .map(FederationCoordinator::federation_stats)
    }

    fn set_quarantine(
        &mut self,
        context: &mut StateCoreContext,
        server: ServerId,
        is_locked_out: bool,
        reply: oneshot::Sender<AdminCoreResult>,
    ) {
        if let Some(federation) = self.federation.as_mut() {
            federation.set_quarantine(context, server, is_locked_out, reply);
        } else {
            let _sent = reply.send(Err(AdminCoreFailure::InvalidTarget));
        }
    }

    fn peer_links(&self) -> PeerLinks {
        if let Some(edge) = &self.edge {
            edge.links()
        } else {
            let federation = self.federation.as_deref();
            federation.map_or_else(PeerLinks::new, FederationCoordinator::links)
        }
    }

    fn end_user_of_edge(&mut self, context: &mut StateCoreContext, user: UserId) -> bool {
        self.queue_removal(context, user)
    }
}

enum ActionStep {
    Continue,
    FollowUp(Vec<RegistrationAction>),
    Close(CloseReason),
}

impl From<RouteOutcome> for ActionStep {
    fn from(outcome: RouteOutcome) -> Self {
        match outcome {
            RouteOutcome::Continue => Self::Continue,
            RouteOutcome::Close(reason) => Self::Close(reason),
        }
    }
}

/// When the time for the registration began and when it ends. It includes what the connection has
/// already used.
fn registration_window(now: MonotonicTick, elapsed: u64) -> Option<(u64, MonotonicTick)> {
    let remaining = REGISTRATION_TIMEOUT_MILLIS.checked_sub(elapsed)?;
    if remaining == 0 {
        return None;
    }
    Some((
        now.get().checked_sub(elapsed)?,
        now.checked_add(remaining).ok()?,
    ))
}

/// When the last line of a request for the encrypted chats came from this client. These lines do not
/// pass here, but they show that it is there. Behind a long request its `PONG` may be late.
fn requests_heard_at(context: &StateCoreContext, generation: ConnectionGeneration) -> Option<u64> {
    let sink = context.sessions().sink_for_generation(generation)?;
    let silence = u64::try_from(sink.request_silence()?.as_millis()).unwrap_or(u64::MAX);
    Some(context.now().get().saturating_sub(silence))
}

/// Restarts the timer that a connection needs after a step.
fn refresh_deadline(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    state: &mut ConnectionState,
    outcome: RouteOutcome,
) {
    if matches!(outcome, RouteOutcome::Close(_)) {
        cancel_connection_timers(context, generation);
        state.deadline = DeadlineState::None;
        return;
    }
    if state.registration.phase() != RegistrationPhase::Registered {
        return;
    }
    if state.registration.has_outstanding_ping() {
        if state.deadline != DeadlineState::Pong {
            schedule_connection_timer(context, generation, TimerKind::Pong, KEEPALIVE_PONG_MILLIS);
            state.deadline = DeadlineState::Pong;
        }
        return;
    }
    let ended = match state.deadline {
        DeadlineState::Registration => Some(TimerKind::RegistrationDeadline),
        DeadlineState::Pong => Some(TimerKind::Pong),
        DeadlineState::Idle | DeadlineState::None => None,
    };
    if let Some(kind) = ended {
        let id = TimedId::Connection(generation);
        context.timers_mut().cancel(kind, id);
    }
    schedule_connection_timer(context, generation, TimerKind::Ping, KEEPALIVE_IDLE_MILLIS);
    state.deadline = DeadlineState::Idle;
}

fn deadline_matches(deadline: DeadlineState, kind: TimerKind) -> bool {
    matches!(
        (deadline, kind),
        (DeadlineState::Registration, TimerKind::RegistrationDeadline)
            | (DeadlineState::Idle, TimerKind::Ping)
            | (DeadlineState::Pong, TimerKind::Pong)
    )
}

fn schedule_connection_timer(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    kind: TimerKind,
    delay: u64,
) {
    let scheduled = context.now().checked_add(delay).is_ok_and(|deadline| {
        let id = TimedId::Connection(generation);
        context.timers_mut().schedule(deadline, kind, id).is_ok()
    });
    if !scheduled {
        context.close_connection(generation, CloseReason::Internal);
    }
}

fn cancel_connection_timers(context: &mut StateCoreContext, generation: ConnectionGeneration) {
    let id = TimedId::Connection(generation);
    for kind in [
        TimerKind::RegistrationDeadline,
        TimerKind::Ping,
        TimerKind::Pong,
        TimerKind::Batch,
        TimerKind::SecretChannelFloor,
    ] {
        context.timers_mut().cancel(kind, id);
    }
    context.discard_secret_floor(generation);
}

/// Answers a line that does not run. Without a refusal its connection ends.
fn refuse_line(
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    mut line: ClientLine,
    command: &str,
    refusal: impl FnOnce() -> Result<WireMessage, RuntimeError>,
) -> RouteOutcome {
    let said = if crate::client_render::reports_errors(command) {
        refusal().map(|frame| line.say(frame))
    } else {
        Ok(())
    };
    match said.and_then(|()| line.finish(context, generation)) {
        Ok(()) => RouteOutcome::Continue,
        Err(error) => {
            line.record(ResultClass::Error);
            line.close(context, generation);
            RouteOutcome::Close(CloseReason::of_failure(error))
        }
    }
}
