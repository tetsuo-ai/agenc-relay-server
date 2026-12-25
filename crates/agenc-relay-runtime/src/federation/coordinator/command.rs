//! Commands of the clients of an edge. The coordinator carries them out like those of its own
//! clients, and its answer is the lines that the client gets.

use agenc_relay_client_wire::WireMessage;
use agenc_relay_domain::federation::{MutationContext, OriginKey};
use agenc_relay_domain::{DomainError, DomainState, QueryPlan};
use agenc_relay_federation_wire::SchemaObject;
use agenc_relay_types::{ServerId, SessionId};

use super::history::{self, HistoryRequest, Wanted};
use super::query::QueryIdentity;
use super::request::{self, FreshRequest, finish_failed};
use super::{FederationCoordinator, Violation, intake, origin};
use crate::RuntimeError;
use crate::channels::{Metered, RemoteChange, RemoteCommand, RemoteDecision, RemoteOutcome};
use crate::federation::LinkId;
use crate::federation::codec::operations::ClientCommand;
use crate::federation::codec::results::{ResultArm, reply_object};
use crate::mutation_render::render_mutation_and_answer;
use crate::state_core::StateCoreContext;
use crate::state_core::session::BoundSession;

/// The session that an edge names for one of its connections, if it has not ended. Any other session
/// belongs to somebody else.
pub(super) fn hosted_session(
    coordinator: &FederationCoordinator,
    domain: &DomainState,
    origin: &OriginKey,
    session_id: SessionId,
) -> Result<Option<BoundSession>, Violation> {
    let Some(user_id) = domain.user_for_session(session_id) else {
        return Ok(None);
    };
    if !origin::sessions_of(coordinator, origin).contains(&user_id) {
        return Err(Violation::Origin);
    }
    Ok(Some(BoundSession {
        session_id,
        user_id,
    }))
}

/// Carries out a command, or goes on with the answer to one.
pub(super) fn run(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    operation: ClientCommand,
) -> Result<(), Violation> {
    let (domain, origin) = (context.domain(), &fresh.key.origin);
    let bound = hosted_session(coordinator, domain, origin, operation.session_id)?;
    let command = bound.ok_or(DomainError::NotFound);
    let mut command = match command.and_then(|bound| read(coordinator, peer, bound, &operation)) {
        Ok(command) => command,
        Err(error) => return finish_failed(coordinator, context, link, peer, fresh, error),
    };
    if let Some(cursor) = operation.cursor {
        return go_on(
            coordinator,
            context,
            link,
            peer,
            fresh,
            &command,
            operation,
            cursor,
        );
    }
    let decision = match command.plan(context, &coordinator.keys) {
        Ok(RemoteOutcome::Query(plan)) => {
            return ask(
                coordinator,
                context,
                link,
                peer,
                fresh,
                &command,
                &operation,
                &plan,
            );
        }
        Ok(RemoteOutcome::History(channel, query)) => {
            let request = HistoryRequest {
                bound: command.bound,
                wanted: Wanted::Messages(channel, query),
            };
            return history::begin(coordinator, context, link, peer, fresh, request, operation);
        }
        Ok(RemoteOutcome::Wait(keys)) => {
            let awaited = Box::new(intake::AwaitedKeys { command, keys });
            return intake::derive_keys(coordinator, context, link, peer, fresh, awaited);
        }
        Ok(RemoteOutcome::Decided(decision)) => Ok(decision),
        Err(error) => Err(error),
    };
    finish(coordinator, context, link, peer, fresh, &command, decision)
}

fn read(
    coordinator: &FederationCoordinator,
    peer: ServerId,
    bound: BoundSession,
    operation: &ClientCommand,
) -> Result<RemoteCommand, DomainError> {
    let relay = coordinator
        .peers
        .get(&peer)
        .and_then(|state| state.name.clone())
        .ok_or(DomainError::Forbidden)?;
    let ClientCommand {
        line, capabilities, ..
    } = operation;
    let metered = if operation.charged {
        Metered::Yes {
            channel_keys: operation.channel_keys,
        }
    } else {
        Metered::No
    };
    RemoteCommand::read(bound, line, capabilities, relay, metered)
}

/// Gives the next page of an answer.
#[allow(clippy::too_many_arguments)]
fn go_on(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    command: &RemoteCommand,
    operation: ClientCommand,
    cursor: [u8; 32],
) -> Result<(), Violation> {
    if command.reads_history() {
        let request = HistoryRequest {
            bound: command.bound,
            wanted: Wanted::Page(cursor),
        };
        return history::begin(coordinator, context, link, peer, fresh, request, operation);
    }
    let identity = match identity(context.domain(), command.bound, &operation) {
        Ok(identity) => identity,
        Err(error) => return finish_failed(coordinator, context, link, peer, fresh, error),
    };
    coordinator.queries.expire(context.now());
    let relay = command.asker().relay;
    let queries = &mut coordinator.queries;
    let page = queries.next_page(context, &identity, relay, cursor);
    request::answer_page(coordinator, context, link, peer, fresh, page)
}

/// Gives the first page of an answer. A client that asks anew waits for no other answer.
#[allow(clippy::too_many_arguments)]
fn ask(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    command: &RemoteCommand,
    operation: &ClientCommand,
    plan: &QueryPlan,
) -> Result<(), Violation> {
    coordinator.queries.expire(context.now());
    coordinator.queries.forget(command.bound.session_id);
    let page = identity(context.domain(), command.bound, operation).and_then(|identity| {
        let queries = &mut coordinator.queries;
        queries.first_page(context, &identity, command.asker(), plan)
    });
    request::answer_page(coordinator, context, link, peer, fresh, page)
}

fn identity(
    domain: &DomainState,
    bound: BoundSession,
    operation: &ClientCommand,
) -> Result<QueryIdentity, DomainError> {
    let session = domain.session(bound.user_id).ok_or(DomainError::NotFound)?;
    let account = session.account_id();
    Ok(QueryIdentity {
        session_id: bound.session_id,
        user_id: bound.user_id,
        account: account.map(|account| (account, session.account_session_generation())),
        command: operation.line.as_bytes().to_vec(),
    })
}

/// Stores what a command changes, or answers why it changes nothing.
pub(super) fn finish(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    command: &RemoteCommand,
    decision: Result<RemoteDecision, RuntimeError>,
) -> Result<(), Violation> {
    let refused = match decision {
        Ok(RemoteDecision::Change(change)) => {
            return store(coordinator, context, link, peer, fresh, command, *change);
        }
        Ok(RemoteDecision::Refused(lines)) => replies(&lines, command),
        Err(error) => Err(error),
    };
    match refused {
        Ok(replies) => {
            let arm = ResultArm::Answered;
            request::finish_without_plan(coordinator, context, link, peer, fresh, arm, replies)
        }
        Err(_) => give_up(coordinator, context, link, peer, fresh),
    }
}

/// Answers a command at which the relay itself has failed. Its state may be wrong, so the client
/// loses its connection, as it does here. The link goes on, because it serves others as well.
fn give_up(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
) -> Result<(), Violation> {
    let error = DomainError::InvariantViolation;
    finish_failed(coordinator, context, link, peer, fresh, error)
}

fn store(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    mut fresh: FreshRequest,
    command: &RemoteCommand,
    change: RemoteChange,
) -> Result<(), Violation> {
    let RemoteChange {
        plan,
        command: shown,
    } = change;
    let bound = command.bound;
    let rendered = render_mutation_and_answer(context, bound, command.asker(), &shown, &plan)
        .and_then(|(fanout, lines)| Ok((fanout, replies(&lines, command)?)));
    let Ok((fanout, replies)) = rendered else {
        return give_up(coordinator, context, link, peer, fresh);
    };
    fresh.mutation = MutationContext::of_command(context.domain(), bound.user_id, &shown);
    if plan.message_batch().is_some() {
        fresh.mutation.client_tags = command.client_tags();
    }
    let result = (ResultArm::Answered, replies);
    request::stage(
        coordinator,
        context,
        link,
        peer,
        fresh,
        result,
        plan,
        fanout,
    )
}

fn replies(
    lines: &[WireMessage],
    command: &RemoteCommand,
) -> Result<Vec<SchemaObject>, RuntimeError> {
    let relay = command.asker().relay;
    lines
        .iter()
        .map(|line| reply_object(line, relay).map_err(|_| RuntimeError::InvalidValue))
        .collect()
}
