//! What becomes of a command: its rates, its rights, and the time, random numbers and channel keys
//! that it needs. It is the same for a client of this relay and for one of an edge.

use agenc_relay_client_wire::{ParsedMessage, RegisteredCommandKind};
use agenc_relay_domain::{
    AuthorizationFailure, AuthorizedCommand, CanonicalCommand, CanonicalCommandView,
    ChannelCommand, ChannelTarget, CommandEnvelope, DomainCommandKind, DomainError, EntropyPurpose,
    ExternalInputRequest, ExternalInputs, HistoryPolicy, PlanDecision, is_expensive_query,
};
use agenc_relay_types::{ChannelInstanceId, EntryId, InviteId, MessageId};

use super::rates::{charge_channel_keys, charge_command};
use crate::RuntimeError;
use crate::state_core::StateCoreContext;
use crate::state_core::session::BoundSession;

/// A command as the client wrote it.
#[derive(Clone, Copy)]
pub(crate) struct TypedCommand<'a> {
    pub(crate) kind: RegisteredCommandKind,
    pub(crate) message: &'a ParsedMessage,
}

impl TypedCommand<'_> {
    /// What the command means in the current state.
    pub(crate) fn convert(
        self,
        context: &StateCoreContext,
    ) -> Result<CanonicalCommand, RuntimeError> {
        crate::command_convert::convert(context.domain(), self.kind, self.message)?
            .resolve_history_default(context.history_default())
            .map_err(|_| RuntimeError::InvalidValue)
    }
}

/// Why a command is not carried out.
pub(crate) enum SessionCommandError {
    /// The client hears `error`, or nothing.
    Public { error: DomainError, silent: bool },
    /// The relay itself has failed.
    Internal(RuntimeError),
}

impl SessionCommandError {
    /// The relay has no room for the command now. Nothing has changed.
    pub(super) const fn busy() -> Self {
        Self::Public {
            error: DomainError::ServerBusy,
            silent: false,
        }
    }
}

impl From<RuntimeError> for SessionCommandError {
    fn from(error: RuntimeError) -> Self {
        Self::Internal(error)
    }
}

impl From<AuthorizationFailure> for SessionCommandError {
    fn from(failure: AuthorizationFailure) -> Self {
        Self::Public {
            error: failure.error(),
            silent: failure.is_silent(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
pub(crate) enum PlannedCommand {
    Ready(PlanDecision),
    /// Slow work on channel keys comes first.
    Crypto(Box<DeferredPlan>),
}

pub(crate) struct DeferredPlan {
    pub(super) authorized: AuthorizedCommand,
    pub(super) external: ExternalInputs,
    pub(super) requests: Vec<ExternalInputRequest>,
    pub(super) render_command: CanonicalCommand,
}

/// Whether a command counts against the rates of its client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Metered {
    /// It is a part of one that has been counted.
    No,
    Yes {
        /// How many of its channel keys the relay of the client lets through.
        channel_keys: u16,
    },
}

/// Plans a command. A metered one costs what the client may do in a time, and an overloaded relay
/// refuses it earlier.
pub(crate) fn plan_session_command(
    context: &mut StateCoreContext,
    bound: BoundSession,
    command: CanonicalCommand,
    typed: Option<TypedCommand<'_>>,
    metered: Metered,
) -> Result<PlannedCommand, SessionCommandError> {
    let kind = command.kind();
    let wants_history = turns_history_on(&command);
    let is_metered = matches!(metered, Metered::Yes { .. });
    if is_metered {
        charge_command(context, bound, &command)?;
    }
    let authorized = authorize_command(context, bound, command)?;
    if is_metered && expensive_query_is_stopped(context, kind) {
        return Err(SessionCommandError::busy());
    }
    let decision = context
        .domain()
        .plan_authorized(authorized, None)
        .map_err(domain_plan_error)?;
    let is_allowed = matches!(decision, PlanDecision::Mutation(_));
    if wants_history && is_allowed && !context.history_enabled() {
        return Err(domain_plan_error(DomainError::BadState));
    }
    let PlanDecision::NeedsExternal(requests) = decision else {
        return Ok(PlannedCommand::Ready(decision));
    };
    if is_metered && channel_creation_is_stopped(context, &requests) {
        return Err(SessionCommandError::busy());
    }
    let typed = typed.ok_or(RuntimeError::InvalidValue)?;
    complete_external_plan(context, bound, typed, &requests, metered)
}

/// Whether the owner of a channel asks for a history. That needs a network that keeps messages.
fn turns_history_on(command: &CanonicalCommand) -> bool {
    let CanonicalCommandView::Channel(ChannelCommand::History(_, policy)) = command.view() else {
        return false;
    };
    policy != HistoryPolicy::Off
}

/// Returns whether the live overload class stops this command as an expensive
/// query (the 80-percent class).
///
/// The class is only measured for a command that is already in the expensive
/// query class, so ordinary authenticated traffic never consults
/// it. The command has been charged before this point, so the refusal is not a
/// cheaper error oracle than the work it replaces.
pub(super) fn expensive_query_is_stopped(
    context: &mut StateCoreContext,
    kind: DomainCommandKind,
) -> bool {
    is_expensive_query(kind)
        && context
            .refresh_overload()
            .stops_guests_and_expensive_queries()
}

/// Returns whether the live overload class stops this plan because it would
/// create a channel (the 90-percent class).
///
/// The domain asks for one channel-instance entropy draw for each join target
/// whose name does not exist yet, so the request vector is the exact,
/// already-computed statement of how many channels this command would create.
/// A join of channels that all exist asks for none and is unaffected.
fn channel_creation_is_stopped(
    context: &mut StateCoreContext,
    requests: &[ExternalInputRequest],
) -> bool {
    let creates = requests.iter().any(|request| {
        matches!(
            request,
            ExternalInputRequest::Entropy {
                purpose: EntropyPurpose::ChannelInstance(_),
                ..
            }
        )
    });
    creates
        && context
            .refresh_overload()
            .stops_connections_and_channel_creation()
}

/// Asks the domain whether the client may do this. What it costs has been paid.
pub(super) fn authorize_command(
    context: &StateCoreContext,
    bound: BoundSession,
    command: CanonicalCommand,
) -> Result<AuthorizedCommand, SessionCommandError> {
    let domain = context.domain();
    let envelope =
        CommandEnvelope::new(bound.session_id, bound.user_id, domain.revision(), command);
    Ok(domain.authorize(envelope)?)
}

fn complete_external_plan(
    context: &mut StateCoreContext,
    bound: BoundSession,
    typed: TypedCommand<'_>,
    requests: &[ExternalInputRequest],
    metered: Metered,
) -> Result<PlannedCommand, SessionCommandError> {
    let authorized = authorize_command(context, bound, typed.convert(context)?)?;
    let external = satisfy_external(context, requests)?;
    let mut requests = crypto_requests(requests)?;
    if let (CanonicalCommandView::Join(targets), Metered::Yes { channel_keys }) =
        (authorized.command().view(), metered)
    {
        let count = charge_channel_keys(context, bound, channel_keys)?;
        keep_first_keys(&mut requests, targets, typed.message, count);
    }
    if requests.is_empty() {
        return plan_completed(context, authorized, external).map(PlannedCommand::Ready);
    }
    Ok(PlannedCommand::Crypto(Box::new(DeferredPlan {
        authorized,
        external,
        requests,
        render_command: typed.convert(context)?,
    })))
}

/// Leaves the checks of the first `count` keys of a JOIN. They belong to the first channels that the
/// client wrote.
fn keep_first_keys(
    requests: &mut Vec<ExternalInputRequest>,
    targets: &[ChannelTarget],
    message: &ParsedMessage,
    count: u16,
) {
    let channels = message.parameters().first().map_or("", String::as_str);
    let first: Vec<&str> = channels.split(',').take(usize::from(count)).collect();
    requests.retain(|request| {
        let ExternalInputRequest::ChannelKeyVerification { target_index, .. } = request else {
            return true;
        };
        let target = targets.get(usize::from(*target_index));
        let name = target.map_or("", |target| target.name().canonical());
        first.iter().any(|typed| typed.eq_ignore_ascii_case(name))
    });
}

/// Plans a command that has what it needs.
pub(super) fn plan_completed(
    context: &StateCoreContext,
    authorized: AuthorizedCommand,
    mut external: ExternalInputs,
) -> Result<PlanDecision, SessionCommandError> {
    match authorized.command().view() {
        CanonicalCommandView::Join(targets) => {
            let known = context.conversations();
            let names = targets.iter().map(ChannelTarget::name);
            let encrypted = names.filter(|name| known.channel(name.canonical()).is_some());
            external.encrypted_channels = encrypted.cloned().collect();
        }
        CanonicalCommandView::Message(message) => {
            external.last_messages = context.last_messages(message);
        }
        _ => {}
    }
    let decision = context.domain().plan_authorized(authorized, Some(external));
    decision.map_err(domain_plan_error)
}

pub(super) fn crypto_requests(
    requests: &[ExternalInputRequest],
) -> Result<Vec<ExternalInputRequest>, RuntimeError> {
    let needs_worker = |request: &&ExternalInputRequest| {
        matches!(
            request,
            ExternalInputRequest::ChannelKeyVerification { .. }
                | ExternalInputRequest::ChannelKeyConstruction { .. }
        )
    };
    let mut selected = Vec::new();
    selected
        .try_reserve_exact(requests.iter().filter(needs_worker).count())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    selected.extend(requests.iter().filter(needs_worker).copied());
    Ok(selected)
}

pub(super) fn domain_plan_error(error: DomainError) -> SessionCommandError {
    match error {
        DomainError::ExternalInputMismatch | DomainError::InvariantViolation => {
            SessionCommandError::Internal(RuntimeError::InvalidValue)
        }
        error => SessionCommandError::Public {
            error,
            silent: false,
        },
    }
}

pub(super) fn satisfy_external(
    context: &mut StateCoreContext,
    requests: &[ExternalInputRequest],
) -> Result<ExternalInputs, RuntimeError> {
    let mut inputs = ExternalInputs::default();
    for request in requests {
        satisfy_one(context, &mut inputs, *request)?;
    }
    Ok(inputs)
}

pub(super) fn satisfy_one(
    context: &mut StateCoreContext,
    inputs: &mut ExternalInputs,
    request: ExternalInputRequest,
) -> Result<(), RuntimeError> {
    match request {
        ExternalInputRequest::UtcNow { .. } => {
            let now = context.utc_milliseconds();
            inputs.utc_now = Some(now.map_err(|_| RuntimeError::InvalidValue)?);
        }
        ExternalInputRequest::MonotonicNow { .. } => inputs.monotonic_now = Some(context.now()),
        ExternalInputRequest::ChannelKeyVerification { .. }
        | ExternalInputRequest::ChannelKeyConstruction { .. } => {}
        ExternalInputRequest::Entropy { purpose, bytes, .. } => {
            if bytes != 16 {
                return Err(RuntimeError::InvalidValue);
            }
            push_entropy(inputs, purpose, context.random()?)?;
        }
    }
    Ok(())
}

pub(super) fn push_entropy(
    inputs: &mut ExternalInputs,
    purpose: EntropyPurpose,
    random: [u8; 16],
) -> Result<(), RuntimeError> {
    match purpose {
        EntropyPurpose::ChannelInstance(_) => {
            reserve_one(&mut inputs.channel_ids)?;
            inputs
                .channel_ids
                .push(ChannelInstanceId::from_bytes(random));
        }
        EntropyPurpose::Message(_) => {
            reserve_one(&mut inputs.message_ids)?;
            inputs.message_ids.push(MessageId::from_bytes(random));
        }
        EntropyPurpose::Invite => {
            reserve_one(&mut inputs.invite_ids)?;
            inputs.invite_ids.push(InviteId::from_bytes(random));
        }
        EntropyPurpose::MaskEntry(_) => {
            reserve_one(&mut inputs.entry_ids)?;
            inputs.entry_ids.push(EntryId::from_bytes(random));
        }
    }
    Ok(())
}

fn reserve_one<T>(values: &mut Vec<T>) -> Result<(), RuntimeError> {
    values
        .try_reserve(1)
        .map_err(|_| RuntimeError::MemoryExhausted)
}
