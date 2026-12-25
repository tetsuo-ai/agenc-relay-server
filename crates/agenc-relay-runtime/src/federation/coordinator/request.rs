//! FREQUEST execution: replay classification, conversion into a domain
//! plan, and the single batch that carries the result.

use agenc_relay_domain::federation::{MutationContext, OperationKey, OriginKey, ReplayDecision};
use agenc_relay_domain::{DomainError, MutationPlan};
use agenc_relay_federation_wire::{
    DecodeBudget, FederationHash32, OperationDescriptor, ReplayKey, RequestHeader, ResultHeader,
    SchemaObject, decode_request_operation, federation_object_id,
};
use agenc_relay_storage::federation_records::{
    COORDINATOR_RESULT_KIND, CoordinatorResultRecord, request_result_key,
};
use agenc_relay_storage::{PersistentRecordValue, ReadPlan, StoredKey, TableId};
use agenc_relay_types::{PublicErrorCode, ServerId};

use super::intake::QueuedRequest;
use super::origin::{self, OriginChange};
use super::{FederationCoordinator, PendingCommit, Violation, command, login, results, retention};
use crate::accounts::Question;
use crate::bridge::StorageReadId;
use crate::federation::codec::operations::FederatedOperation;
use crate::federation::codec::results::{ResultArm, SessionRegistered, failure_code};
use crate::federation::{IngressCharge, LinkId};
use crate::mutation_render::render_mutation;
use crate::registration::session::{Newcomer, plan_session};
use crate::state_core::durable::RecordWrite;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::session::BoundSession;
use crate::state_core::{StageRefused, StateCoreContext};

/// The decode ceiling for one request object: the base object bound plus
/// the nested value allowance of the generic codec.
const REQUEST_DECODE_BYTES: usize = 262_144;
const REQUEST_DECODE_VALUES: usize = 4_096;

/// The identity of one fresh request being executed.
pub(super) struct FreshRequest {
    pub(super) key: OperationKey,
    pub(super) header: RequestHeader,
    pub(super) descriptor: OperationDescriptor,
    pub(super) request_object_id: FederationHash32,
    pub(super) mutation: MutationContext,
    pub(super) charge: Option<IngressCharge>,
}

/// A request received again whose stored result is being read back.
pub(super) struct Replay {
    pub(super) read: StorageReadId,
    link: LinkId,
    peer: ServerId,
    descriptor: OperationDescriptor,
}

/// Executes the request whose turn it is.
pub(super) fn execute(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    queued: QueuedRequest,
) -> Result<(), Violation> {
    let QueuedRequest {
        link,
        descriptor,
        object,
        charge,
    } = queued;
    let mut budget = DecodeBudget::new(REQUEST_DECODE_BYTES, REQUEST_DECODE_VALUES);
    let request = SchemaObject::decode_exact("FederationRequest", object.as_slice(), &mut budget)
        .map_err(|_| Violation::Codec)?;
    let header = RequestHeader::from_object(&request).map_err(|_| Violation::Codec)?;
    check_descriptor(coordinator, peer, &descriptor, &header, object.object_id())?;
    let key = operation_key(&header.replay_key);
    let fresh = FreshRequest {
        key,
        header,
        descriptor,
        request_object_id: object.object_id(),
        mutation: MutationContext::default(),
        charge,
    };
    match classify(coordinator, &key, &header, object.object_id())? {
        Classified::Replay => replay(coordinator, context, link, peer, descriptor, &header),
        Classified::Expired => expire_request(coordinator, context, link, peer, fresh),
        Classified::Fresh => {
            let operation = decode_request_operation(&request, &mut budget)
                .and_then(|arm| FederatedOperation::from_object(header.opcode, &arm))
                .map_err(|_| Violation::Codec)?;
            run_operation(coordinator, context, link, peer, fresh, operation)
        }
    }
}

/// The operation that a replay key names.
pub(super) const fn operation_key(key: &ReplayKey) -> OperationKey {
    OperationKey {
        origin: OriginKey {
            home_server_id: key.home_server_id,
            server_incarnation: key.server_incarnation,
            origin_id: key.origin_id,
        },
        generation: key.origin_generation,
        sequence: key.operation_sequence,
    }
}

/// The replay key that names an operation.
pub(super) const fn replay_key(key: &OperationKey) -> ReplayKey {
    ReplayKey {
        home_server_id: key.origin.home_server_id,
        server_incarnation: key.origin.server_incarnation,
        origin_id: key.origin.origin_id,
        origin_generation: key.generation,
        operation_sequence: key.sequence,
    }
}

/// An expired replay ends its origin without advancing or rewriting its
/// committed sequence. The refusal follows the durable fence checkpoint.
fn expire_request(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
) -> Result<(), Violation> {
    let fence = OriginChange::fenced(coordinator, context, fresh.key.origin)?;
    let result = encode_result(
        coordinator,
        &fresh,
        &ResultArm::Failed(PublicErrorCode::ORIGINEXPIRED),
        vec![],
    )?;
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let write = fence.row(coordinator, revision)?;
    let fanout = FanoutRequest::empty();
    context
        .stage_durable_with_records(plan, fanout, None, vec![write])
        .map_err(|_| Violation::Ceiling)?;
    coordinator.pending = Some(PendingCommit::OriginExpired {
        peer,
        link,
        descriptor: fresh.descriptor,
        result,
        fence: Box::new(fence),
        _charge: fresh.charge,
    });
    Ok(())
}

/// What the replay classifier decided for a request.
enum Classified {
    Fresh,
    Replay,
    Expired,
}

/// Classifies one request against the origin table; a conflict, request
/// identity reuse, or gap fails the link. The edge then declares its
/// origins again and repeats what has not been answered.
fn classify(
    coordinator: &FederationCoordinator,
    key: &OperationKey,
    header: &RequestHeader,
    object_id: FederationHash32,
) -> Result<Classified, Violation> {
    let retained = coordinator.retained.get(key).copied();
    let decision = coordinator
        .origins
        .classify_request(*key, header.request_id, *object_id.as_bytes(), retained)
        .map_err(|_| Violation::Origin)?;
    match decision {
        ReplayDecision::Fresh => Ok(Classified::Fresh),
        ReplayDecision::ExactDuplicate => Ok(Classified::Replay),
        ReplayDecision::Conflict | ReplayDecision::RequestIdReuse | ReplayDecision::Gap => {
            Err(Violation::Origin)
        }
        ReplayDecision::Expired => Ok(Classified::Expired),
    }
}

pub(super) fn check_descriptor(
    coordinator: &FederationCoordinator,
    peer: ServerId,
    descriptor: &OperationDescriptor,
    header: &RequestHeader,
    object_id: FederationHash32,
) -> Result<(), Violation> {
    let key = &header.replay_key;
    let matches = header.network_id == coordinator.config.network_id
        && key.home_server_id == peer
        && descriptor.addressed_server_id == coordinator.config.server_id
        && descriptor.describes(key, header.request_id, object_id);
    if matches {
        Ok(())
    } else {
        Err(Violation::Misaddressed)
    }
}

/// Answers an exact duplicate with the durable result, read back from
/// storage so the bytes are identical to the first answer.
fn replay(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    descriptor: OperationDescriptor,
    header: &RequestHeader,
) -> Result<(), Violation> {
    let key = request_result_key(header.replay_key.to_bytes()).map_err(|_| Violation::Codec)?;
    coordinator.counters.requests_replayed =
        coordinator.counters.requests_replayed.saturating_add(1);
    let read = context
        .submit_storage_read(ReadPlan::exact(TableId::RequestResult, key))
        .map_err(|_| Violation::Ceiling)?;
    coordinator.replay = Some(Replay {
        read,
        link,
        peer,
        descriptor,
    });
    Ok(())
}

/// Completes a replay once its durable result row is read back.
pub(super) fn replay_completed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    message: crate::bridge::StorageReadCompletionMessage,
) {
    let Some(Replay {
        link,
        peer,
        descriptor,
        ..
    }) = coordinator
        .replay
        .take_if(|replay| replay.read == message.read_id)
    else {
        return;
    };
    let result = message.result.ok().and_then(|result| {
        let record = result.records.into_iter().next()?;
        let opened = context
            .open_storage_plaintext(TableId::RequestResult, &record.key, &record.sealed_record)
            .ok()?;
        let value = PersistentRecordValue::decode(
            TableId::RequestResult,
            opened.expose_for_storage_codec(),
        )
        .ok()?;
        Some(value)
    });
    match result {
        Some(value)
            if value.record_kind()
                == agenc_relay_storage::history_records::HISTORY_COORDINATOR_RESULT_KIND =>
        {
            let replay =
                agenc_relay_storage::history_records::HistoryCoordinatorResultRecord::decode(
                    value.body(),
                )
                .map_err(|_| Violation::Codec)
                .and_then(|record| {
                    super::history::restore(coordinator, context, link, peer, descriptor, record)
                });
            if let Err(error) = replay {
                coordinator.fail_link(context, link, peer, error);
            }
        }
        Some(value) => match CoordinatorResultRecord::decode(value.body()) {
            Ok(record) => {
                let link = (link, peer);
                results::send(coordinator, context, link, descriptor, record.result_object);
            }
            Err(_) => coordinator.fail_link(context, link, peer, Violation::Origin),
        },
        None => coordinator.fail_link(context, link, peer, Violation::Origin),
    }
}

fn run_operation(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    operation: FederatedOperation,
) -> Result<(), Violation> {
    // A connection has one session, for good, and a login only counts before it.
    let may_register = fresh.key.generation == 0
        && coordinator
            .held_origins
            .get(&fresh.key.origin)
            .is_none_or(|held| held.session.is_none());
    match operation {
        FederatedOperation::Login { .. } | FederatedOperation::SessionOpen { .. }
            if !may_register =>
        {
            Err(Violation::Origin)
        }
        FederatedOperation::Login {
            mechanism,
            first,
            message,
            channel_binding,
        } => {
            let question = Question {
                mechanism,
                first,
                message,
                server: peer,
                channel_binding,
            };
            login::ask(coordinator, link, peer, fresh, question)
        }
        FederatedOperation::SessionOpen {
            logged_in,
            nickname,
            realname,
        } => {
            let login = coordinator.logins.of(&fresh.key.origin);
            let newcomer = if logged_in && login.is_none() {
                // The coordinator has restarted since the login.
                Err(DomainError::Forbidden)
            } else {
                Ok(Newcomer {
                    server: peer,
                    nickname: &nickname,
                    realname: &realname,
                    login: login.filter(|_| logged_in),
                })
            };
            open_session(coordinator, context, link, peer, fresh, newcomer)
        }
        FederatedOperation::SessionClose { session_id, reason } => {
            let (domain, origin) = (context.domain(), &fresh.key.origin);
            let hosted = command::hosted_session(coordinator, domain, origin, session_id)?;
            if hosted.is_some() {
                coordinator.queries.forget(session_id);
                coordinator.history.forget(origin);
            }
            let hosted = hosted.ok_or(DomainError::NotFound);
            let ended = hosted.and_then(|bound| end_session(context, bound, &reason));
            close_session(coordinator, context, link, peer, fresh, ended)
        }
        FederatedOperation::Command(command) => {
            command::run(coordinator, context, link, peer, fresh, command)
        }
    }
}

/// Commits a rendered page, or the failure the renderer reported.
pub(super) fn answer_page(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    page: Result<super::query::Page, DomainError>,
) -> Result<(), Violation> {
    match page {
        Ok(page) => {
            let result = finish_without_plan(
                coordinator,
                context,
                link,
                peer,
                fresh,
                page.arm,
                page.replies,
            );
            settle_query_page(coordinator, context.now(), result, page.receipt)
        }
        Err(error) => finish_failed(coordinator, context, link, peer, fresh, error),
    }
}

fn settle_query_page(
    coordinator: &mut FederationCoordinator,
    now: agenc_relay_types::MonotonicTick,
    result: Result<(), Violation>,
    receipt: Option<super::query::QueryReceipt>,
) -> Result<(), Violation> {
    if result.is_ok()
        && let Some(PendingCommit::Request { query, .. }) = coordinator.pending.as_mut()
    {
        *query = receipt;
        return Ok(());
    }
    if let Some(receipt) = receipt {
        coordinator.queries.reject_page(receipt, now);
    }
    Err(result.err().unwrap_or(Violation::Codec))
}

fn open_session(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    newcomer: Result<Newcomer<'_>, DomainError>,
) -> Result<(), Violation> {
    let planned = newcomer.and_then(|newcomer| {
        let session = plan_session(context, &newcomer)?;
        Ok((session, newcomer.login))
    });
    let (session, login) = match planned {
        Ok(planned) => planned,
        Err(error) => return finish_failed(coordinator, context, link, peer, fresh, error),
    };
    let arm = ResultArm::SessionRegistered(SessionRegistered {
        session_id: session.bound.session_id,
        user_id: session.bound.user_id,
        account: login.map(|login| (login.account_id, login.generation.get())),
    });
    let result = (arm, Vec::new());
    let (plan, fanout) = (session.plan, session.fanout);
    stage(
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

/// What the end of a session changes, and what others hear of it.
struct EndedSession {
    plan: MutationPlan,
    fanout: FanoutRequest,
    mutation: MutationContext,
}

fn end_session(
    context: &StateCoreContext,
    bound: BoundSession,
    reason: &str,
) -> Result<EndedSession, DomainError> {
    let command = crate::channels::quit(reason);
    let plan = context.domain().plan_session_disconnected(bound.user_id)?;
    let fanout = render_mutation(context, bound, None, &command, &plan)
        .map_err(|_| DomainError::InvariantViolation)?;
    Ok(EndedSession {
        plan,
        fanout,
        mutation: MutationContext::of_command(context.domain(), bound.user_id, &command),
    })
}

fn close_session(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    mut fresh: FreshRequest,
    ended: Result<EndedSession, DomainError>,
) -> Result<(), Violation> {
    let EndedSession {
        plan,
        fanout,
        mutation,
    } = match ended {
        Ok(ended) => ended,
        Err(error) => return finish_failed(coordinator, context, link, peer, fresh, error),
    };
    fresh.mutation = mutation;
    let result = (ResultArm::Answered, Vec::new());
    stage(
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

/// Stages one mutation plan with its result, origin, and projection rows.
#[allow(clippy::too_many_arguments)]
pub(super) fn stage(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    result: (ResultArm, Vec<SchemaObject>),
    plan: MutationPlan,
    fanout: FanoutRequest,
) -> Result<(), Violation> {
    let (arm, replies) = result;
    let opened = match &arm {
        ResultArm::SessionRegistered(registered) => Some(registered.user_id),
        _ => None,
    };
    let revision = plan.resulting_revision().get();
    let encoded = encode_result(coordinator, &fresh, &arm, replies)?;
    let received = retention::received(coordinator, &fresh.header);
    let writes = request_rows(coordinator, &fresh, &encoded, &received, revision)?;
    context.set_mutation_context(fresh.mutation.clone());
    match context.stage_durable_with_records(plan, fanout, None, writes) {
        Ok(crate::state_core::StageAccepted::Staged) => {
            coordinator.pending = Some(PendingCommit::Request {
                peer,
                link,
                key: fresh.key,
                request_object_id: fresh.request_object_id,
                result: encoded,
                descriptor: fresh.descriptor,
                received,
                charge: fresh.charge,
                query: None,
                opened,
                change: Some(Box::new(fresh.header)),
            });
            Ok(())
        }
        Ok(crate::state_core::StageAccepted::AppliedInStep(_)) => Err(Violation::Codec),
        Err(refused) => {
            let error = match refused {
                StageRefused::Domain(error) => error,
                StageRefused::Fanout(_) | StageRefused::Busy | StageRefused::Quiescing => {
                    DomainError::ServerBusy
                }
            };
            // The description of the change is used up, and the answer needs none.
            let mutation = MutationContext::default();
            let fresh = FreshRequest { mutation, ..fresh };
            finish_failed(coordinator, context, link, peer, fresh, error)
        }
    }
}

/// Answers a request that produced no plan with a durable `failed` result.
pub(super) fn finish_failed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    error: DomainError,
) -> Result<(), Violation> {
    let arm = ResultArm::Failed(failure_code(error));
    finish_without_plan(coordinator, context, link, peer, fresh, arm, Vec::new())
}

/// Answers a request that produced no plan with a durable result carrying
/// `arm` and `replies`, staged behind a checkpoint plan.
pub(super) fn finish_without_plan(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    arm: ResultArm,
    replies: Vec<SchemaObject>,
) -> Result<(), Violation> {
    if matches!(arm, ResultArm::Failed(_)) {
        coordinator.counters.requests_failed =
            coordinator.counters.requests_failed.saturating_add(1);
    }
    let encoded = encode_result(coordinator, &fresh, &arm, replies)?;
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let received = retention::received(coordinator, &fresh.header);
    let writes = request_rows(coordinator, &fresh, &encoded, &received, revision)?;
    let fanout = FanoutRequest::empty();
    context
        .stage_durable_with_records(plan, fanout, None, writes)
        .map_err(|_| Violation::Ceiling)?;
    coordinator.pending = Some(PendingCommit::Request {
        peer,
        link,
        key: fresh.key,
        request_object_id: fresh.request_object_id,
        result: encoded,
        descriptor: fresh.descriptor,
        received,
        charge: fresh.charge,
        query: None,
        opened: None,
        change: None,
    });
    Ok(())
}

/// Builds the complete `FederationResult` bytes for one request.
pub(super) fn encode_result(
    coordinator: &FederationCoordinator,
    fresh: &FreshRequest,
    arm: &ResultArm,
    replies: Vec<SchemaObject>,
) -> Result<Vec<u8>, Violation> {
    let header = ResultHeader {
        network_id: coordinator.config.network_id,
        replay_key: fresh.header.replay_key,
        request_id: fresh.header.request_id,
        request_object_id: fresh.request_object_id,
        result_kind: arm.kind(),
    };
    crate::federation::codec::results::encode_result(fresh.header.opcode, &header, arm, replies)
        .map_err(|_| Violation::Codec)
}

/// The rows of a fresh request: its result, its connection, and the results that go with it.
fn request_rows(
    coordinator: &FederationCoordinator,
    fresh: &FreshRequest,
    encoded: &[u8],
    received: &[OperationKey],
    revision: u64,
) -> Result<Vec<RecordWrite>, Violation> {
    let result_body = CoordinatorResultRecord {
        request_id: *fresh.header.request_id.as_bytes(),
        request_object_id: *fresh.request_object_id.as_bytes(),
        result_object_id: *federation_object_id(encoded).as_bytes(),
        result_object: encoded.to_vec(),
    }
    .encode()
    .map_err(|_| Violation::Codec)?;
    let result_key =
        request_result_key(fresh.header.replay_key.to_bytes()).map_err(|_| Violation::Codec)?;
    let result_write = row(
        TableId::RequestResult,
        COORDINATOR_RESULT_KIND,
        result_key,
        revision,
        result_body,
    )?;
    let next_sequence = fresh
        .key
        .sequence
        .checked_add(1)
        .ok_or(Violation::Ceiling)?;
    let origin_write =
        origin::advanced_row(coordinator, fresh.key.origin, next_sequence, revision)?;
    let deletions = received.iter().map(retention::deletion);
    [Ok(result_write), Ok(origin_write)]
        .into_iter()
        .chain(deletions)
        .collect()
}

pub(super) fn row(
    table: TableId,
    kind: u16,
    key: StoredKey,
    revision: u64,
    body: Vec<u8>,
) -> Result<RecordWrite, Violation> {
    let plaintext = PersistentRecordValue::new(table, kind, revision, 0, None, Vec::new(), body)
        .and_then(|value| value.encode())
        .map_err(|_| Violation::Codec)?;
    RecordWrite::put(table, key, plaintext).map_err(|_| Violation::Codec)
}
