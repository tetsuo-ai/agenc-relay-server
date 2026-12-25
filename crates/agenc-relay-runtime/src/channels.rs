//! Registered command execution through the pure domain authorization and
//! mutation pipeline.
//!
//! This executor owns the complete registered-command path: admission,
//! authorization, external inputs, bounded channel-key crypto continuations,
//! commit-coupled rendering, and transport-safe session removal.

mod deferred_authority;
mod history;
mod keys;
mod plan;
mod rates;
mod remote;

use std::collections::BTreeMap;

use agenc_relay_client_wire::{
    CapabilityState, ParsedMessage, RegisteredCommandHandoff, RegisteredCommandKind,
};
use agenc_relay_domain::federation::MutationContext;
use agenc_relay_domain::{
    CanonicalCommand, CanonicalCommandView, DomainError, MutationPlan, PlanDecision,
};
use agenc_relay_types::{BoundedUtf8, ControlPolicy};

use crate::RuntimeError;
use crate::bridge::crypto::{ChannelKeyVerifier, ChannelKeyVerifierRecord, CryptoJobOutput};
use crate::bridge::{CryptoCompletionMessage, CryptoJobId};
use crate::connection::sink::ConnectionGeneration;
use crate::mutation_render::{
    render_join_without_names, render_mutation, render_mutation_and_answer,
};
use crate::observe::metrics::ResultClass;
use crate::state_core::inbox::CloseReason;
use crate::state_core::session::BoundSession;
use crate::state_core::timers::{TimedId, TimerEntry, TimerKind};
use crate::state_core::{
    CommandObservation, RouteOutcome, StageRefused, StagedOrigin, StateCoreContext,
};
use crate::sync::Arc;
use keys::KeyWork;
use plan::{
    DeferredPlan, PlannedCommand, SessionCommandError, TypedCommand, domain_plan_error,
    plan_session_command,
};

pub(crate) use keys::ChannelKeys;
pub(crate) use plan::Metered;
pub(crate) use rates::{channel_keys_of, charge_channel_keys_by_address};
pub(crate) use remote::{RemoteChange, RemoteCommand, RemoteDecision, RemoteKeys, RemoteOutcome};

const COMMAND_DEADLINE_MILLIS: u64 = 30_000;

#[derive(Clone, Copy)]
struct ClientReply<'a> {
    generation: ConnectionGeneration,
    capabilities: &'a CapabilityState,
    request: TypedCommand<'a>,
}

struct SessionCommandInput<'a> {
    reply: Option<ClientReply<'a>>,
    command: CanonicalCommand,
    close_reason: Option<&'a str>,
    metered: Metered,
}

#[derive(Clone, Copy)]
struct DeferredOrigin<'a> {
    generation: ConnectionGeneration,
    bound: BoundSession,
    kind: RegisteredCommandKind,
    capabilities: &'a CapabilityState,
}

impl<'a> ClientReply<'a> {
    const fn render_input(
        self,
        requester: agenc_relay_types::UserId,
    ) -> crate::client_render::ReplyInput<'a> {
        crate::client_render::ReplyInput {
            requester,
            generation: self.generation,
            capabilities: self.capabilities,
            request: self.request.message,
        }
    }
}

enum CommandExecution {
    Complete(ResultClass),
    Crypto(Box<DeferredPlan>),
}

enum ConvertedCommand {
    Ready(CanonicalCommand),
    Rejected(ResultClass),
}

struct PendingCryptoCommand {
    sequence: u64,
    generation: ConnectionGeneration,
    bound: BoundSession,
    kind: RegisteredCommandKind,
    capabilities: CapabilityState,
    message: ParsedMessage,
    render_command: CanonicalCommand,
    work: KeyWork,
    observation: CommandObservation,
}

/// Bounded registered-command crypto continuations owned by StateCore's
/// router. The actual worker bridge remains in [`StateCoreContext`].
pub struct RegisteredCommandExecutor {
    keys: ChannelKeys,
    pending: BTreeMap<CryptoJobId, PendingCryptoCommand>,
    by_connection: BTreeMap<ConnectionGeneration, CryptoJobId>,
    by_sequence: BTreeMap<u64, CryptoJobId>,
    next_sequence: u64,
    history: history::HistoryReaders,
    /// The clients whose command has gone on, and perhaps ended.
    released: Vec<ConnectionGeneration>,
}

impl RegisteredCommandExecutor {
    /// Creates an empty continuation owner around the reviewed Argon2 adapter
    /// and process-local dummy verifier.
    #[must_use]
    pub fn new(verifier: Arc<dyn ChannelKeyVerifier>, dummy: ChannelKeyVerifierRecord) -> Self {
        Self {
            keys: ChannelKeys { verifier, dummy },
            pending: BTreeMap::new(),
            by_connection: BTreeMap::new(),
            by_sequence: BTreeMap::new(),
            next_sequence: 1,
            history: history::HistoryReaders::default(),
            released: Vec::new(),
        }
    }

    /// Whether a client's last command waits for work on a channel key or for the history that it
    /// reads.
    pub(crate) fn is_working(&self, generation: ConnectionGeneration) -> bool {
        self.by_connection.contains_key(&generation) || self.reads_history(generation)
    }

    /// The clients that may have stopped waiting since this was asked last.
    pub(crate) fn take_released(&mut self) -> Vec<ConnectionGeneration> {
        std::mem::take(&mut self.released)
    }

    /// Returns whether no deferred registered command spans a reload.
    pub(crate) fn reload_ready(&self) -> bool {
        self.pending.is_empty()
            && self.by_connection.is_empty()
            && self.by_sequence.is_empty()
            && self.history.is_idle()
    }
}

impl RegisteredCommandExecutor {
    fn defer(
        &mut self,
        context: &mut StateCoreContext,
        origin: DeferredOrigin<'_>,
        mut message: ParsedMessage,
        plan: Box<DeferredPlan>,
        observation: CommandObservation,
    ) -> Result<(), RuntimeError> {
        let prepared = self.prepare(context, &origin, &mut message, *plan);
        let (sequence, capabilities, work, render_command) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                context.complete_command_observation(observation, ResultClass::Error);
                return Err(error);
            }
        };
        let pending = PendingCryptoCommand {
            sequence,
            generation: origin.generation,
            bound: origin.bound,
            kind: origin.kind,
            capabilities,
            message,
            render_command,
            work,
            observation,
        };
        self.go_on(context, pending)
    }

    fn prepare(
        &mut self,
        context: &mut StateCoreContext,
        origin: &DeferredOrigin<'_>,
        message: &mut ParsedMessage,
        plan: DeferredPlan,
    ) -> Result<(u64, CapabilityState, KeyWork, CanonicalCommand), RuntimeError> {
        let (work, render_command) =
            KeyWork::prepare(context, origin.bound, message, plan, &self.keys)?;
        let capabilities = origin
            .capabilities
            .try_clone()
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        let sequence = self.next_sequence;
        let next_sequence = sequence.checked_add(1).ok_or(RuntimeError::Overflow)?;
        let deadline = context
            .now()
            .checked_add(COMMAND_DEADLINE_MILLIS)
            .map_err(|_| RuntimeError::Overflow)?;
        context.timers_mut().schedule(
            deadline,
            TimerKind::CommandDeadline,
            TimedId::Sequence(sequence),
        )?;
        self.next_sequence = next_sequence;
        Ok((sequence, capabilities, work, render_command))
    }

    /// Hands out the next piece of work of a command, or carries it out if there is none left.
    fn go_on(
        &mut self,
        context: &mut StateCoreContext,
        mut pending: PendingCryptoCommand,
    ) -> Result<(), RuntimeError> {
        match pending.work.submit_next(context) {
            Ok(Some(job)) => self.await_job(context, pending, job),
            Ok(None) => {
                cancel_command_timer(context, pending.sequence);
                finish_pending(context, pending)
            }
            Err(error) => refuse_pending(context, pending, error),
        }
    }

    fn await_job(
        &mut self,
        context: &mut StateCoreContext,
        pending: PendingCryptoCommand,
        job_id: CryptoJobId,
    ) -> Result<(), RuntimeError> {
        let generation = pending.generation;
        let sequence = pending.sequence;
        if self.pending.contains_key(&job_id)
            || self.by_connection.contains_key(&generation)
            || self.by_sequence.contains_key(&sequence)
        {
            context.crypto_mut().cancel(job_id);
            cancel_command_timer(context, sequence);
            context.complete_command_observation(pending.observation, ResultClass::Error);
            return Err(RuntimeError::InvalidValue);
        }
        self.by_connection.insert(generation, job_id);
        self.by_sequence.insert(sequence, job_id);
        self.pending.insert(job_id, pending);
        Ok(())
    }

    /// Resumes one matching deferred command; unrelated job IDs are ignored
    /// for the account-service dispatcher.
    pub(crate) fn crypto_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: CryptoCompletionMessage<CryptoJobOutput>,
    ) -> Result<(), (ConnectionGeneration, RuntimeError)> {
        let Some(mut pending) = self.take_pending(message.job_id) else {
            return Ok(());
        };
        let generation = pending.generation;
        let finished = match pending.work.complete(message.output) {
            Ok(()) => self.go_on(context, pending),
            Err(error) => refuse_pending(context, pending, error),
        };
        finished.map_err(|error| (generation, error))
    }

    /// Drops one disconnected connection's side-effect-free continuation.
    pub(crate) fn connection_closed(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) {
        self.close_history(context, generation);
        let Some(job_id) = self.by_connection.get(&generation).copied() else {
            return;
        };
        if let Some(pending) = self.take_pending(job_id) {
            context.crypto_mut().cancel(job_id);
            cancel_command_timer(context, pending.sequence);
            context.complete_command_observation(pending.observation, ResultClass::Closed);
        }
    }

    /// Applies the fixed pre-commit deadline to one deferred command.
    pub(crate) fn timer_fired(
        &mut self,
        context: &mut StateCoreContext,
        entry: TimerEntry,
    ) -> Result<bool, (ConnectionGeneration, RuntimeError)> {
        let TimedId::Sequence(sequence) = entry.id else {
            return Ok(false);
        };
        if entry.kind != TimerKind::CommandDeadline {
            return Ok(false);
        }
        if self.expire_history_timer(context, sequence)? {
            return Ok(true);
        }
        let Some(job_id) = self.by_sequence.get(&sequence).copied() else {
            return Ok(true);
        };
        let Some(pending) = self.take_pending(job_id) else {
            return Ok(true);
        };
        context.crypto_mut().cancel(job_id);
        let generation = pending.generation;
        refuse_pending(context, pending, SessionCommandError::busy())
            .map(|()| true)
            .map_err(|error| (generation, error))
    }

    fn take_pending(&mut self, job_id: CryptoJobId) -> Option<PendingCryptoCommand> {
        let pending = self.pending.remove(&job_id)?;
        self.released.push(pending.generation);
        self.by_connection.remove(&pending.generation);
        self.by_sequence.remove(&pending.sequence);
        Some(pending)
    }
}

impl RegisteredCommandExecutor {
    /// Executes one registered handoff or owns its deferred crypto continuation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn route_registered(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
        bound: Option<BoundSession>,
        capabilities: &CapabilityState,
        current_nickname: &mut Option<String>,
        handoff: RegisteredCommandHandoff,
        observation: CommandObservation,
    ) -> Result<RouteOutcome, RuntimeError> {
        // The response floor of a concealed target is measured from here:
        // the start of one parsed, admitted command's processing.
        context.begin_secret_floor(generation);
        let Some(bound) = bound else {
            context.complete_command_observation(observation, ResultClass::Rejected);
            return Ok(RouteOutcome::Close(CloseReason::Internal));
        };
        let mut observation = Some(observation);
        let (kind, message) = handoff.into_parts();
        let request = TypedCommand {
            kind,
            message: &message,
        };
        let reply = ClientReply {
            generation,
            capabilities,
            request,
        };
        let command = match convert_registered_command(context, bound, reply) {
            Ok(ConvertedCommand::Ready(command)) => command,
            Ok(ConvertedCommand::Rejected(result)) => {
                complete_observation(context, &mut observation, result);
                return Ok(RouteOutcome::Continue);
            }
            Err(error) => {
                complete_observation(context, &mut observation, ResultClass::Error);
                return Err(error);
            }
        };
        if matches!(command.view(), CanonicalCommandView::Chathistory(_, _)) {
            let result = self.start_history(
                context,
                DeferredOrigin {
                    generation,
                    bound,
                    kind,
                    capabilities,
                },
                message,
                command,
                &mut observation,
            );
            if result.is_err() {
                complete_observation(context, &mut observation, ResultClass::Error);
            }
            return result;
        }
        let next_nickname = match command.view() {
            CanonicalCommandView::Nick(nickname) => Some(nickname.presentation().to_owned()),
            _ => None,
        };
        let channel_keys = channel_keys_of(&message);
        match execute_session_command(
            context,
            bound,
            SessionCommandInput {
                reply: Some(reply),
                command,
                close_reason: None,
                metered: Metered::Yes { channel_keys },
            },
            &mut observation,
        ) {
            Ok(CommandExecution::Complete(result)) => {
                complete_observation(context, &mut observation, result);
                if result == ResultClass::Ok
                    && let Some(nickname) = next_nickname
                {
                    *current_nickname = Some(nickname);
                }
                context.attach_local_join_request(generation, message);
            }
            Ok(CommandExecution::Crypto(plan)) => {
                let Some(observation) = observation.take() else {
                    return Err(RuntimeError::InvalidValue);
                };
                self.defer(
                    context,
                    DeferredOrigin {
                        generation,
                        bound,
                        kind,
                        capabilities,
                    },
                    message,
                    plan,
                    observation,
                )?;
            }
            Err(error) => {
                complete_observation(context, &mut observation, ResultClass::Error);
                return Err(error);
            }
        }
        Ok(RouteOutcome::Continue)
    }
}

fn convert_registered_command(
    context: &mut StateCoreContext,
    bound: BoundSession,
    reply: ClientReply<'_>,
) -> Result<ConvertedCommand, RuntimeError> {
    match convert_command(context, bound, reply.request) {
        Ok(command) => Ok(ConvertedCommand::Ready(command)),
        Err(error) => refuse(context, bound, reply, error).map(ConvertedCommand::Rejected),
    }
}

/// What a command means, or why it means nothing.
fn convert_command(
    context: &StateCoreContext,
    bound: BoundSession,
    typed: TypedCommand<'_>,
) -> Result<CanonicalCommand, SessionCommandError> {
    let session = context.domain().session(bound.user_id);
    let has_account = session.is_some_and(|session| session.account_id().is_some());
    crate::command_convert::require_channel_control_account(typed.kind, has_account)
        .map_err(RuntimeError::CommandRefused)
        .and_then(|()| typed.convert(context))
        .map_err(|error| {
            let error = match error {
                RuntimeError::CommandRefused(error) => error,
                RuntimeError::InvalidValue | RuntimeError::LimitExceeded => {
                    DomainError::InvalidArgument
                }
                error => return SessionCommandError::Internal(error),
            };
            SessionCommandError::Public {
                error,
                silent: !crate::client_render::reports_errors(typed.message.command()),
            }
        })
}

/// Tells the client why its command is not carried out.
fn refuse(
    context: &mut StateCoreContext,
    bound: BoundSession,
    reply: ClientReply<'_>,
    error: SessionCommandError,
) -> Result<ResultClass, RuntimeError> {
    let (error, silent) = match error {
        SessionCommandError::Public { error, silent } => (error, silent),
        SessionCommandError::Internal(error) => return Err(error),
    };
    let reply = reply.render_input(bound.user_id);
    crate::client_render::render_domain_failure(context, reply, error, silent, None)?;
    Ok(result_for_domain_error(error))
}

fn finish_pending(
    context: &mut StateCoreContext,
    pending: PendingCryptoCommand,
) -> Result<(), RuntimeError> {
    let PendingCryptoCommand {
        generation,
        bound,
        kind,
        capabilities,
        message,
        render_command,
        work,
        observation,
        ..
    } = pending;
    let mut observation = Some(observation);
    let reply = ClientReply {
        generation,
        capabilities: &capabilities,
        request: TypedCommand {
            kind,
            message: &message,
        },
    };
    let outcome = match work.finish(context) {
        Ok(decision) => execute_planned_command(
            context,
            bound,
            Some(reply),
            &render_command,
            decision,
            &mut observation,
        ),
        Err(error) => refuse(context, bound, reply, error),
    };
    let result = outcome.as_ref().copied().unwrap_or(ResultClass::Error);
    complete_observation(context, &mut observation, result);
    outcome?;
    context.attach_local_join_request(generation, message);
    Ok(())
}

/// Ends a command whose work on keys has come to nothing.
fn refuse_pending(
    context: &mut StateCoreContext,
    pending: PendingCryptoCommand,
    error: SessionCommandError,
) -> Result<(), RuntimeError> {
    cancel_command_timer(context, pending.sequence);
    let reply = ClientReply {
        generation: pending.generation,
        capabilities: &pending.capabilities,
        request: TypedCommand {
            kind: pending.kind,
            message: &pending.message,
        },
    };
    let outcome = refuse(context, pending.bound, reply, error);
    let result = outcome.as_ref().copied().unwrap_or(ResultClass::Error);
    context.complete_command_observation(pending.observation, result);
    outcome.map(|_| ())
}

fn cancel_command_timer(context: &mut StateCoreContext, sequence: u64) {
    context
        .timers_mut()
        .cancel(TimerKind::CommandDeadline, TimedId::Sequence(sequence));
}

fn complete_observation(
    context: &StateCoreContext,
    observation: &mut Option<CommandObservation>,
    result: ResultClass,
) {
    if let Some(observation) = observation.take() {
        context.complete_command_observation(observation, result);
    }
}

const fn result_for_domain_error(error: DomainError) -> ResultClass {
    if matches!(error, DomainError::ServerBusy) {
        ResultClass::Busy
    } else {
        ResultClass::Rejected
    }
}

/// Stages removal of one registered domain session after its transport ends.
pub(crate) fn close_registered(context: &mut StateCoreContext, bound: BoundSession, reason: &str) {
    let mut observation = None;
    let _result = execute_session_command(
        context,
        bound,
        SessionCommandInput {
            reply: None,
            command: quit(reason),
            close_reason: Some(reason),
            metered: Metered::No,
        },
        &mut observation,
    );
}

/// The command that ends the session of a client that has left, with its last words.
pub(crate) fn quit(reason: &str) -> CanonicalCommand {
    let text = |reason| BoundedUtf8::try_from_str(reason, ControlPolicy::RejectAll);
    let reason = text(reason).or_else(|_| text("connection closed"));
    CanonicalCommand::quit(reason.ok())
}

fn execute_session_command(
    context: &mut StateCoreContext,
    bound: BoundSession,
    input: SessionCommandInput<'_>,
    observation: &mut Option<CommandObservation>,
) -> Result<CommandExecution, RuntimeError> {
    let SessionCommandInput {
        reply,
        command,
        close_reason,
        metered,
    } = input;
    let planned =
        match plan_session_command(context, bound, command, reply.map(|r| r.request), metered) {
            Ok(planned) => planned,
            Err(error) => {
                let reply = reply.ok_or(RuntimeError::InvalidValue)?;
                return refuse(context, bound, reply, error).map(CommandExecution::Complete);
            }
        };
    let decision = match planned {
        PlannedCommand::Ready(decision) => decision,
        PlannedCommand::Crypto(plan) => return Ok(CommandExecution::Crypto(plan)),
    };
    let render_command = match reply {
        Some(reply) => reply.request.convert(context)?,
        None => quit(close_reason.unwrap_or_default()),
    };
    execute_planned_command(
        context,
        bound,
        reply,
        &render_command,
        decision,
        observation,
    )
    .map(CommandExecution::Complete)
}

fn execute_planned_command(
    context: &mut StateCoreContext,
    bound: BoundSession,
    reply: Option<ClientReply<'_>>,
    render_command: &CanonicalCommand,
    decision: PlanDecision,
    observation: &mut Option<CommandObservation>,
) -> Result<ResultClass, RuntimeError> {
    let PlanDecision::Mutation(plan) = decision else {
        return complete_nonmutation(context, bound, reply, decision);
    };
    let input = reply.map(|reply| reply.render_input(bound.user_id));
    let prepared = context.prepare_local_join(bound, input, render_command, &plan);
    let names_have_room = !matches!(
        prepared,
        Err(RuntimeError::LimitExceeded | RuntimeError::MemoryExhausted)
    );
    let mut local_join = if names_have_room { prepared? } else { None };
    let result = (|| {
        let fanout = match (local_join.as_mut(), input) {
            (Some(prepared), Some(input)) => {
                let asker = input.asker(context);
                let (fanout, frames) =
                    render_mutation_and_answer(context, bound, asker, render_command, &plan)?;
                prepared.frames = frames;
                fanout
            }
            (_, Some(input)) if !names_have_room => {
                render_join_without_names(context, bound, input, render_command, &plan)?
            }
            _ => render_mutation(context, bound, input, render_command, &plan)?,
        };
        let mut description =
            MutationContext::of_command(context.domain(), bound.user_id, render_command);
        if let (Some(_), Some(reply)) = (plan.message_batch(), reply) {
            description.client_tags = reply.request.message.client_only_tags();
        }
        context.set_mutation_context(description);
        let settled = stage_durable_command(context, bound, plan, fanout, reply, observation);
        // If it did not come to the staging, the next change must not get this description.
        context.set_mutation_context(MutationContext::default());
        settled
    })();
    context.settle_local_join(local_join, result == Ok(ResultClass::Ok));
    result
}

fn stage_durable_command(
    context: &mut StateCoreContext,
    bound: BoundSession,
    plan: MutationPlan,
    fanout: crate::state_core::fanout::FanoutRequest,
    reply: Option<ClientReply<'_>>,
    observation: &mut Option<CommandObservation>,
) -> Result<ResultClass, RuntimeError> {
    let origin = durable_command_origin(context, bound, reply, observation)?;
    let staged = if reply.is_none() {
        context.stage_shutdown_session_close(plan, fanout)
    } else {
        context.stage_durable(plan, fanout, origin)
    };
    match staged {
        Ok(_) => Ok(ResultClass::Ok),
        Err(error) => render_durable_stage_refusal(context, bound, reply, error),
    }
}

fn render_durable_stage_refusal(
    context: &mut StateCoreContext,
    bound: BoundSession,
    reply: Option<ClientReply<'_>>,
    error: StageRefused,
) -> Result<ResultClass, RuntimeError> {
    let Some(reply) = reply else {
        return Err(stage_error(error));
    };
    let error = durable_stage_refusal_error(error)?;
    let result = result_for_domain_error(error);
    crate::client_render::render_domain_failure(
        context,
        reply.render_input(bound.user_id),
        error,
        reply.request.message.command() == "NOTICE",
        None,
    )?;
    Ok(result)
}

fn durable_stage_refusal_error(error: StageRefused) -> Result<DomainError, RuntimeError> {
    match error {
        StageRefused::Fanout(_) | StageRefused::Busy | StageRefused::Quiescing => {
            Ok(DomainError::ServerBusy)
        }
        StageRefused::Domain(error) => match domain_plan_error(error) {
            SessionCommandError::Public { error, .. } => Ok(error),
            SessionCommandError::Internal(error) => Err(error),
        },
    }
}

fn durable_command_origin(
    context: &StateCoreContext,
    bound: BoundSession,
    reply: Option<ClientReply<'_>>,
    observation: &mut Option<CommandObservation>,
) -> Result<Option<StagedOrigin>, RuntimeError> {
    let Some(reply) = reply else {
        return Ok(None);
    };
    let nickname = crate::client_render::requester_nickname(context, bound.user_id);
    let refusal = crate::client_render::failure_frames(
        reply.capabilities,
        context.server_prefix(),
        &nickname,
        reply.request.message,
        DomainError::ServerBusy,
        None,
    )?;
    let frames = crate::client_render::logical_frames(
        context.server_prefix(),
        reply.request.message,
        refusal,
    )?;
    Ok(Some(
        StagedOrigin::with_rejection_frames(reply.generation, frames)
            .with_observation(observation.take()),
    ))
}

fn complete_nonmutation(
    context: &mut StateCoreContext,
    bound: BoundSession,
    reply: Option<ClientReply<'_>>,
    decision: PlanDecision,
) -> Result<ResultClass, RuntimeError> {
    match decision {
        PlanDecision::Query(plan) => {
            let reply = reply.ok_or(RuntimeError::InvalidValue)?;
            answer_query(context, reply.render_input(bound.user_id), &plan)
        }
        PlanDecision::Rejected(plan) => {
            if let Some(reply) = reply {
                crate::client_render::render_rejected(
                    context,
                    reply.render_input(bound.user_id),
                    &plan,
                )?;
            }
            let result = if plan
                .failures()
                .iter()
                .all(|failure| failure.error() == DomainError::ServerBusy)
            {
                ResultClass::Busy
            } else {
                ResultClass::Rejected
            };
            Ok(result)
        }
        PlanDecision::Mutation(_) | PlanDecision::NeedsExternal(_) => {
            Err(RuntimeError::InvalidValue)
        }
    }
}

/// Answers a query, or refuses it as busy when its reply has no room: no
/// line of a reply is sent before all of it is reserved. A client that has
/// left gets none.
fn answer_query(
    context: &mut StateCoreContext,
    reply: crate::client_render::ReplyInput<'_>,
    plan: &agenc_relay_domain::QueryPlan,
) -> Result<ResultClass, RuntimeError> {
    if context.sessions().has_left(reply.generation) {
        return Ok(ResultClass::Closed);
    }
    match crate::query_render::render_query(context, reply, plan) {
        Ok(()) => Ok(ResultClass::Ok),
        Err(RuntimeError::LimitExceeded | RuntimeError::MemoryExhausted) => {
            let error = DomainError::ServerBusy;
            crate::client_render::render_domain_failure(context, reply, error, false, None)?;
            Ok(ResultClass::Busy)
        }
        Err(error) => Err(error),
    }
}

fn stage_error(error: StageRefused) -> RuntimeError {
    match error {
        StageRefused::Fanout(_) => RuntimeError::MemoryExhausted,
        StageRefused::Busy | StageRefused::Quiescing => RuntimeError::LimitExceeded,
        StageRefused::Domain(_) => RuntimeError::InvalidValue,
    }
}

#[cfg(test)]
mod tests {
    mod deferred_revision;
    mod key_work;
    mod plan;
    mod rates;
    mod refusals;
    mod support;

    use super::*;
    use crate::state_core::fanout::FanoutRefused;

    #[test]
    fn durable_stage_refusals_are_public_only_when_safe() {
        for refusal in [StageRefused::Busy, StageRefused::Quiescing] {
            assert!(matches!(
                durable_stage_refusal_error(refusal),
                Ok(DomainError::ServerBusy)
            ));
        }
        assert!(matches!(
            durable_stage_refusal_error(StageRefused::Domain(DomainError::StaleRevision)),
            Ok(DomainError::StaleRevision)
        ));
        assert!(matches!(
            durable_stage_refusal_error(StageRefused::Domain(DomainError::InvariantViolation)),
            Err(RuntimeError::InvalidValue)
        ));
    }

    #[test]
    fn a_change_that_cannot_be_stored_is_an_error_of_its_own_kind() {
        let no_memory = StageRefused::Fanout(FanoutRefused::MemoryExhausted);
        let forbidden = StageRefused::Domain(DomainError::Forbidden);
        assert_eq!(stage_error(StageRefused::Busy), RuntimeError::LimitExceeded);
        assert_eq!(
            stage_error(StageRefused::Quiescing),
            RuntimeError::LimitExceeded
        );
        assert_eq!(stage_error(forbidden), RuntimeError::InvalidValue);
        assert_eq!(stage_error(no_memory), RuntimeError::MemoryExhausted);
    }

    #[test]
    fn executor_reload_fence_checks_each_owned_index() {
        let ChannelKeys { verifier, dummy } = support::keys();
        let mut executor = RegisteredCommandExecutor::new(verifier, dummy);
        assert!(executor.reload_ready());

        executor
            .by_connection
            .insert(ConnectionGeneration::new(1), CryptoJobId::new(1));
        assert!(!executor.reload_ready());
        executor.by_connection.clear();

        executor.by_sequence.insert(1, CryptoJobId::new(1));
        assert!(!executor.reload_ready());
        executor.by_sequence.clear();
        assert!(executor.reload_ready());
    }
}
