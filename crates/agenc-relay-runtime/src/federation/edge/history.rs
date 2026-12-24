//! Metadata-only history receipts and connection-bound output behind durable admission.

#[cfg(test)]
#[path = "history/tests/history.rs"]
mod tests;

use std::collections::BTreeMap;

use agenc_relay_client_wire::{Answer, ParsedMessage, WireMessage};
use agenc_relay_domain::{DomainError, HistoryPolicy, HistoryQuery, PersistencePolicy, Visibility};
use agenc_relay_federation_wire::{
    FederationHash32, HistoryPage, RequestHeader, ResultHeader, federation_object_id,
};
use agenc_relay_storage::history_records::{
    HISTORY_EDGE_REQUEST_KIND, HistoryAuthorizationBinding, HistoryEdgePhase,
    HistoryEdgeRequestRecord, HistoryRequestIdentity,
};
use agenc_relay_storage::{PersistentRecordValue, TableId};
use agenc_relay_types::{ChannelInstanceId, RequestId, UserId};

use super::request::{self, EdgeCompletion, PendingKind};
use super::{EdgeFederation, PendingCommit, Phase, Violation, link_loss};
use crate::client_render::Unanswered;
use crate::connection::ConnectionGeneration;
use crate::federation::codec::{
    history as codec, operations::FederatedOperation, results::ResultArm,
};
use crate::state_core::StateCoreContext;
use crate::state_core::durable::AccountServiceDurableWrite;
use crate::state_core::fanout::{FanoutRequest, FanoutReservation};

const MAX_ACTIVE: usize = 256;
const QUERY_MILLISECONDS: u64 = 600_000;
const PAGE_BACKING: usize = 524_288;

#[derive(Default)]
pub(super) struct HistoryRequests {
    records: BTreeMap<RequestId, HistoryEdgeRequestRecord>,
    batches: BTreeMap<ConnectionGeneration, Batch>,
    retention: crate::federation::history_retention::Retention,
}

struct Batch {
    channel: ChannelInstanceId,
    query: HistoryQuery,
    token: Option<[u8; 32]>,
    authorization: Option<HistoryAuthorizationBinding>,
    page: u32,
    count: usize,
    last_sequence: u64,
    deadline: u64,
}

pub(super) struct Prepared {
    generation: ConnectionGeneration,
    record: HistoryEdgeRequestRecord,
    action: Action,
}

enum Action {
    Send {
        header: RequestHeader,
        bytes: Vec<u8>,
        message: Box<ParsedMessage>,
    },
    Page(PageOutput),
    Expired,
}

struct PageOutput {
    reservation: FanoutReservation,
    /// How the answer goes on after this page.
    answer: Answer,
    channel: ChannelInstanceId,
    token: [u8; 32],
    next: Option<[u8; 32]>,
    count: usize,
    last_sequence: u64,
    expires: u64,
}

pub(super) fn begin(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    message: Box<ParsedMessage>,
    operation: FederatedOperation,
) -> Result<(), (Box<ParsedMessage>, DomainError)> {
    if !available(edge, context, generation) {
        return Err((message, DomainError::BadState));
    }
    if edge.history.batches.len() >= MAX_ACTIVE
        || edge.history.batches.contains_key(&generation)
        || edge.commit.is_some()
    {
        return Err((message, DomainError::ServerBusy));
    }
    let FederatedOperation::HistoryQuery {
        channel_id,
        selector,
        limit,
        ..
    } = &operation
    else {
        return Err((message, DomainError::InvalidArgument));
    };
    let Ok(query) = codec::query_of(selector, *limit) else {
        return Err((message, DomainError::InvalidArgument));
    };
    let deadline = context.now().get().saturating_add(QUERY_MILLISECONDS);
    let batch = Batch {
        channel: *channel_id,
        query,
        token: None,
        authorization: None,
        page: 0,
        count: 0,
        last_sequence: 0,
        deadline,
    };
    edge.history.batches.insert(generation, batch);
    stage_query(edge, context, generation, &operation, message).map_err(|message| {
        edge.history.batches.remove(&generation);
        (message, DomainError::ServerBusy)
    })
}

/// Whether a record of the connection's `CHATHISTORY` is staged and not yet
/// committed: its first send before the request is registered, or the next
/// page's send between two pages. At every other step until its last page
/// the query's request is pending.
pub(super) fn record_staged(edge: &EdgeFederation, generation: ConnectionGeneration) -> bool {
    matches!(
        &edge.commit,
        Some(PendingCommit::History(prepared)) if prepared.generation == generation
    )
}

/// Stores the request for a page. It is sent once it is stored.
fn stage_query(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    operation: &FederatedOperation,
    message: Box<ParsedMessage>,
) -> Result<(), Box<ParsedMessage>> {
    let Ok((_, header, bytes)) = request::prepare_request(edge, context, generation, operation)
    else {
        return Err(message);
    };
    let staged = request_record(context, &header, &bytes)
        .and_then(|record| stage_record(edge, context, &record).map(|()| record));
    let Ok(record) = staged else {
        rollback_sequence(edge, generation, header.replay_key.operation_sequence);
        return Err(message);
    };
    edge.commit = Some(PendingCommit::History(Box::new(Prepared {
        generation,
        record,
        action: Action::Send {
            header,
            bytes,
            message,
        },
    })));
    Ok(())
}

fn request_record(
    context: &StateCoreContext,
    header: &RequestHeader,
    bytes: &[u8],
) -> Result<HistoryEdgeRequestRecord, Violation> {
    let deadline = wall_now(context)?
        .checked_add(QUERY_MILLISECONDS)
        .ok_or(Violation::Ceiling)?;
    Ok(HistoryEdgeRequestRecord {
        request: HistoryRequestIdentity {
            replay_key: header.replay_key.to_bytes(),
            request_id: *header.request_id.as_bytes(),
            request_object_id: *federation_object_id(bytes).as_bytes(),
            request_object: bytes.to_vec(),
        },
        original_result_object_id: None,
        expired_result_object_id: None,
        authorization: None,
        deadline_unix_milliseconds: deadline,
        phase: HistoryEdgePhase::Pending,
        sink_gone: false,
    })
}

pub(super) fn receive(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    header: ResultHeader,
    object_id: FederationHash32,
    arm: ResultArm,
) -> Result<Vec<EdgeCompletion>, Violation> {
    let pending = edge
        .pending
        .get(&header.request_id)
        .ok_or(Violation::Consistency)?;
    let generation = pending.generation;
    if header.completion_event_id.is_some() || edge.commit.is_some() {
        return Err(Violation::Consistency);
    }
    let Some(record) = edge.history.records.get(&header.request_id).cloned() else {
        // Nobody waits for the page: its client left, or was answered when
        // the link was lost.
        return Ok(complete(edge, context, header.request_id, arm));
    };
    match arm {
        ResultArm::HistoryPage(page) => {
            let prepared = prepare_page(edge, context, generation, record, object_id, &page)?;
            stage(edge, context, prepared).map_err(|(_, error)| error)?;
            Ok(Vec::new())
        }
        ResultArm::HistoryExpired {
            original_result_object_id,
        } => {
            let prepared =
                prepare_expired(generation, record, object_id, original_result_object_id)?;
            stage(edge, context, prepared).map_err(|(_, error)| error)?;
            Ok(Vec::new())
        }
        arm @ ResultArm::Failed { .. } => {
            forget(edge, generation);
            Ok(complete(edge, context, header.request_id, arm))
        }
        _ => Err(Violation::Consistency),
    }
}

/// Finishes a request with a result that carries no page to its client.
fn complete(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    id: RequestId,
    arm: ResultArm,
) -> Vec<EdgeCompletion> {
    if let Some(pending) = edge.pending.get_mut(&id) {
        pending.result = Some(arm);
    }
    request::completed(edge, context, id)
}

fn prepare_page(
    edge: &EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    mut record: HistoryEdgeRequestRecord,
    object_id: FederationHash32,
    page: &HistoryPage,
) -> Result<Prepared, Violation> {
    let PageBinding {
        auth,
        channel,
        token,
        next,
    } = validate_page(edge, generation, &record, object_id, page)?;
    record.authorization = Some(auth);
    record.original_result_object_id = Some(*object_id.as_bytes());
    record.phase = HistoryEdgePhase::Received;
    match authorize(edge, context, generation, channel, auth) {
        Ok(()) => {}
        Err(Violation::Phase) => return Ok(expired(generation, record)),
        Err(error) => return Err(error),
    }
    prepare_authorized_page(
        edge,
        context,
        generation,
        record,
        page,
        PageBinding {
            auth,
            channel,
            token,
            next,
        },
    )
}

fn prepare_authorized_page(
    edge: &EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    record: HistoryEdgeRequestRecord,
    page: &HistoryPage,
    binding: PageBinding,
) -> Result<Prepared, Violation> {
    let PageBinding {
        auth: _,
        channel,
        token,
        next,
    } = binding;
    let batch = edge
        .history
        .batches
        .get(&generation)
        .ok_or(Violation::Consistency)?;
    let prepared_snapshot = context
        .prepare_query_snapshot(generation, 7, PAGE_BACKING)
        .map_err(|_| Violation::Ceiling)?;
    let channel_name = crate::federation::codec::channel_name_of(
        agenc_relay_federation_wire::access::structure(page.as_object(), "channel_name")
            .map_err(|_| Violation::Codec)?,
    )
    .map_err(|_| Violation::Codec)?;
    let messages = checked_messages(page, &channel_name, batch)?;
    let expires = messages
        .iter()
        .map(|message| message.expires_unix_milliseconds)
        .min()
        .unwrap_or(record.deadline_unix_milliseconds);
    if !wall_now(context).is_ok_and(|now| now < expires) {
        return Ok(expired(generation, record));
    }
    let (answer, frames) = render_page(
        edge,
        context,
        &record,
        &channel_name,
        &messages,
        next.is_none(),
    )?;
    let request = context
        .fanout_request_to(generation, frames)
        .map_err(|_| Violation::Ceiling)?;
    let permit = prepared_snapshot
        .finish(messages.len(), PAGE_BACKING)
        .map_err(|_| Violation::Ceiling)?;
    let reservation = context
        .reserve_query_fanout(&request, permit)
        .map_err(|_| Violation::Ceiling)?;
    Ok(Prepared {
        generation,
        record,
        action: Action::Page(PageOutput {
            reservation,
            answer,
            channel,
            token,
            next,
            count: messages.len(),
            last_sequence: messages
                .last()
                .map_or(batch.last_sequence, |message| message.channel_sequence),
            expires,
        }),
    })
}

fn render_page(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    record: &HistoryEdgeRequestRecord,
    channel_name: &agenc_relay_domain::ChannelNameValue,
    messages: &[agenc_relay_storage::history_records::HistoryMessageRecord],
    last: bool,
) -> Result<(Answer, Vec<WireMessage>), Violation> {
    let auth = record.authorization.ok_or(Violation::Consistency)?;
    let capabilities = context
        .sessions()
        .capabilities_for_user(UserId::from_bytes(auth.user_id))
        .ok_or(Violation::Phase)?;
    let mut answer = client_line(edge, record)?.answer().clone();
    let frames = crate::history_render::page(
        &mut answer,
        crate::history_render::PageInput {
            prefix: &edge.config.server_name,
            capabilities,
            channel: channel_name,
            messages,
            last,
        },
    )
    .map_err(|_| Violation::Codec)?;
    Ok((answer, frames))
}

/// The client's line that the recorded request reads history for.
fn client_line<'a>(
    edge: &'a EdgeFederation,
    record: &HistoryEdgeRequestRecord,
) -> Result<&'a ParsedMessage, Violation> {
    let id = RequestId::from_bytes(record.request.request_id);
    match edge.pending.get(&id).map(|pending| &pending.kind) {
        Some(PendingKind::Command { message, .. }) => Ok(message),
        _ => Err(Violation::Consistency),
    }
}

fn authorize(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    generation: ConnectionGeneration,
    channel: ChannelInstanceId,
    auth: HistoryAuthorizationBinding,
) -> Result<(), Violation> {
    if edge.phase != Phase::Active
        || !context.history_enabled()
        || !context.history_clock_safe()
        || context.sessions().sink_for_generation(generation).is_none()
    {
        return Err(Violation::Phase);
    }
    let batch = edge
        .history
        .batches
        .get(&generation)
        .ok_or(Violation::Consistency)?;
    if context.now().get() >= batch.deadline {
        return Err(Violation::Phase);
    }
    let origin = edge
        .origins
        .get(&generation)
        .ok_or(Violation::Consistency)?;
    let (session_id, user_id) = origin.session.ok_or(Violation::Consistency)?;
    if session_id.as_bytes() != &auth.session_id || user_id.as_bytes() != &auth.user_id {
        return Err(Violation::Consistency);
    }
    authorize_account(edge, user_id, auth)?;
    authorize_membership(edge, user_id, channel, auth.membership_revision)
}

fn authorize_account(
    edge: &EdgeFederation,
    user_id: UserId,
    auth: HistoryAuthorizationBinding,
) -> Result<(), Violation> {
    let session = edge.replica.session(user_id).ok_or(Violation::Phase)?;
    let account = session
        .account
        .map(|(account, generation)| (account, generation.get()));
    let expected = auth
        .account_id
        .map(|account| {
            agenc_relay_types::AccountId::parse_wire_bytes(&account)
                .map(|id| (id, auth.account_session_generation))
        })
        .transpose()
        .map_err(|_| Violation::Consistency)?;
    if account != expected {
        return Err(Violation::Phase);
    }
    Ok(())
}

fn authorize_membership(
    edge: &EdgeFederation,
    user_id: UserId,
    channel: ChannelInstanceId,
    revision: u64,
) -> Result<(), Violation> {
    let membership = edge
        .replica
        .membership(channel, user_id)
        .ok_or(Violation::Phase)?;
    let detail = edge.replica.channel(channel).ok_or(Violation::Phase)?;
    if membership.membership_revision.get() != revision
        || detail.visibility != Visibility::Listed
        || detail.persistence != PersistencePolicy::Registered
        || detail.history == HistoryPolicy::Off
    {
        return Err(Violation::Phase);
    }
    Ok(())
}

fn stage(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    prepared: Prepared,
) -> Result<(), (Box<Prepared>, Violation)> {
    let result = stage_record(edge, context, &prepared.record);
    if let Err(error) = result {
        return Err((Box::new(prepared), error));
    }
    edge.commit = Some(PendingCommit::History(Box::new(prepared)));
    Ok(())
}

fn stage_record(
    edge: &EdgeFederation,
    context: &mut StateCoreContext,
    record: &HistoryEdgeRequestRecord,
) -> Result<(), Violation> {
    if edge.commit.is_some() {
        return Err(Violation::Ceiling);
    }
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let body = record.encode().map_err(|_| Violation::Codec)?;
    let key =
        agenc_relay_storage::federation_records::request_result_key(record.request.replay_key)
            .map_err(|_| Violation::Codec)?;
    let plaintext = PersistentRecordValue::new(
        TableId::RequestResult,
        HISTORY_EDGE_REQUEST_KIND,
        plan.resulting_revision().get(),
        0,
        None,
        Vec::new(),
        body,
    )
    .and_then(|record| record.encode())
    .map_err(|_| Violation::Codec)?;
    let write = AccountServiceDurableWrite::put(TableId::RequestResult, key, plaintext)
        .map_err(|_| Violation::Codec)?;
    let fanout = FanoutRequest::new(Vec::new(), Vec::new()).map_err(|_| Violation::Ceiling)?;
    context
        .stage_durable_with_account_service(plan, fanout, None, 0, vec![write])
        .map(|_| ())
        .map_err(|_| Violation::Ceiling)
}

pub(super) fn committed(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    mut prepared: Prepared,
) -> Vec<EdgeCompletion> {
    let generation = prepared.generation;
    let id = RequestId::from_bytes(prepared.record.request.request_id);
    edge.history.records.insert(id, prepared.record.clone());
    if prepared.record.phase == HistoryEdgePhase::Received && !prepared.record.sink_gone {
        prepared.record.phase = HistoryEdgePhase::Rendered;
        return match stage(edge, context, prepared) {
            Ok(()) => Vec::new(),
            Err((prepared, _)) => rejected(edge, context, *prepared),
        };
    }
    match prepared.action {
        Action::Send { .. } if prepared.record.sink_gone => {
            edge.history.records.remove(&id);
            Vec::new()
        }
        Action::Send {
            header, message, ..
        } if edge.phase != Phase::Active => {
            edge.history.records.remove(&id);
            rollback_sequence(edge, generation, header.replay_key.operation_sequence);
            end_early(
                edge,
                context,
                generation,
                Some(message),
                Unanswered::NetworkDown,
            )
        }
        Action::Send {
            header,
            bytes,
            message,
        } => {
            let kind = PendingKind::Command {
                message,
                echo_channels: None,
            };
            request::register_request(edge, context, generation, (id, header, bytes), kind);
            Vec::new()
        }
        Action::Page(output) => committed_page(edge, context, generation, prepared.record, output),
        Action::Expired => expire(edge, context, id, generation),
    }
}

/// Goes on after a page was sent: with the request for the page at `next`,
/// or with the commands that waited for the end of the read.
fn finish_page(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    id: RequestId,
    generation: ConnectionGeneration,
    next: Option<[u8; 32]>,
) -> Vec<EdgeCompletion> {
    let message = take_line(edge, id);
    let Some(cursor) = next else {
        edge.history.batches.remove(&generation);
        return request::dispatch_deferred(edge, context, generation);
    };
    let Some(message) = message else {
        return Vec::new();
    };
    let staged = match next_query(edge, generation, cursor) {
        Some(operation) => stage_query(edge, context, generation, &operation, message),
        None => Err(message),
    };
    match staged {
        Ok(()) => Vec::new(),
        Err(message) => end_early(
            edge,
            context,
            generation,
            Some(message),
            Unanswered::QueryExpired,
        ),
    }
}

fn next_query(
    edge: &EdgeFederation,
    generation: ConnectionGeneration,
    cursor: [u8; 32],
) -> Option<FederatedOperation> {
    let batch = edge.history.batches.get(&generation)?;
    let (session_id, _) = edge.origins.get(&generation)?.session?;
    Some(FederatedOperation::HistoryQuery {
        session_id,
        channel_id: batch.channel,
        selector: codec::selector_object(batch.query.selector()).ok()?,
        limit: batch.query.limit(),
        cursor: Some(cursor),
    })
}

/// Removes an answered request and returns the client's line, if a client
/// still waits for the rest of the answer.
fn take_line(edge: &mut EdgeFederation, id: RequestId) -> Option<Box<ParsedMessage>> {
    edge.history.records.remove(&id);
    let pending = edge.pending.remove(&id)?;
    match pending.kind {
        PendingKind::Command { message, .. } if !pending.sink_gone => Some(message),
        _ => None,
    }
}

/// Ends a read whose page may not be shown.
fn expire(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    id: RequestId,
    generation: ConnectionGeneration,
) -> Vec<EdgeCompletion> {
    let message = take_line(edge, id);
    end_early(edge, context, generation, message, Unanswered::QueryExpired)
}

/// Ends a read before its last page, inside its batch when a page was sent.
fn end_early(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    message: Option<Box<ParsedMessage>>,
    reason: Unanswered,
) -> Vec<EdgeCompletion> {
    edge.history.batches.remove(&generation);
    let mut completions = match message {
        Some(message) => link_loss::give_up(edge, context, generation, message, Vec::new(), reason),
        None => Vec::new(),
    };
    completions.extend(request::dispatch_deferred(edge, context, generation));
    completions
}

/// Ends the read whose request or page could not be stored.
pub(super) fn rejected(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    prepared: Prepared,
) -> Vec<EdgeCompletion> {
    edge.fail_link(context, Violation::Ceiling);
    let generation = prepared.generation;
    match prepared.action {
        Action::Send { .. } if prepared.record.sink_gone => Vec::new(),
        Action::Send {
            header, message, ..
        } => {
            rollback_sequence(edge, generation, header.replay_key.operation_sequence);
            end_early(
                edge,
                context,
                generation,
                Some(message),
                Unanswered::QueryExpired,
            )
        }
        Action::Page(_) | Action::Expired => {
            let id = RequestId::from_bytes(prepared.record.request.request_id);
            expire(edge, context, id, generation)
        }
    }
}

fn rollback_sequence(edge: &mut EdgeFederation, generation: ConnectionGeneration, sequence: u64) {
    if let Some(origin) = edge.origins.get_mut(&generation)
        && origin.sequence == sequence.saturating_add(1)
    {
        origin.sequence = sequence;
    }
}

fn wall_now(context: &StateCoreContext) -> Result<u64, Violation> {
    if !context.history_clock_safe() {
        return Err(Violation::Phase);
    }
    context
        .utc_now()
        .map_err(|_| Violation::Ceiling)?
        .get()
        .checked_mul(1_000)
        .ok_or(Violation::Ceiling)
}

pub(super) fn connection_closed(edge: &mut EdgeFederation, generation: ConnectionGeneration) {
    let sequence = mark_pending_sink_gone(edge.commit.as_mut(), generation);
    if let Some(sequence) = sequence {
        rollback_sequence(edge, generation, sequence);
    }
    forget(edge, generation);
}

/// Forgets the connection's read. A page that still arrives is dropped.
pub(super) fn forget(edge: &mut EdgeFederation, generation: ConnectionGeneration) {
    if edge.history.batches.remove(&generation).is_none() {
        return;
    }
    let pending = &edge.pending;
    edge.history.records.retain(|id, _| {
        pending
            .get(id)
            .is_none_or(|request| request.generation != generation)
    });
}

impl EdgeFederation {
    pub(crate) fn retain_history(&mut self, context: &mut StateCoreContext) {
        if self.commit.is_none() {
            self.history.retention.begin(context);
        }
    }

    pub(crate) fn owns_history_read(&self, id: crate::bridge::StorageReadId) -> bool {
        self.history.retention.owns(id)
    }

    pub(crate) fn history_read_completed(
        &mut self,
        context: &mut StateCoreContext,
        message: crate::bridge::StorageReadCompletionMessage,
    ) {
        self.history.retention.completed();
        if self.commit.is_some() || context.pending_len() != 0 {
            return;
        }
        let Ok(result) = message.result else {
            return;
        };
        let Ok(plan) = context.domain().plan_account_service_checkpoint() else {
            return;
        };
        let cleanup = self.history.retention.prepare(
            context,
            &result,
            plan.resulting_revision().get(),
            HISTORY_EDGE_REQUEST_KIND,
            |key| {
                !self
                    .pending
                    .values()
                    .any(|pending| pending.header.replay_key.to_bytes() == *key)
                    && !self.origins.values().any(|origin| {
                        !origin.deleted
                            && origin.origin_id.as_bytes() == &key[32..48]
                            && self.config.incarnation.as_bytes() == &key[16..32]
                    })
            },
        );
        let Ok(mut cleanup) = cleanup else {
            return;
        };
        if cleanup.writes.is_empty() {
            self.history.retention.committed(&cleanup);
            return;
        }
        let Ok(fanout) = FanoutRequest::new(Vec::new(), Vec::new()) else {
            return;
        };
        if context
            .stage_durable_with_account_service(
                plan,
                fanout,
                None,
                0,
                std::mem::take(&mut cleanup.writes),
            )
            .is_ok()
        {
            self.commit = Some(PendingCommit::HistoryCleanup(cleanup));
        }
    }
}

pub(super) fn cleanup_committed(
    edge: &mut EdgeFederation,
    cleanup: crate::federation::history_retention::Cleanup,
) {
    edge.history.retention.committed(&cleanup);
}

fn mark_pending_sink_gone(
    pending: Option<&mut PendingCommit>,
    generation: ConnectionGeneration,
) -> Option<u64> {
    let Some(PendingCommit::History(prepared)) = pending else {
        return None;
    };
    if prepared.generation != generation {
        return None;
    }
    prepared.record.sink_gone = true;
    match prepared.action {
        Action::Send { header, .. } => Some(header.replay_key.operation_sequence),
        _ => None,
    }
}

struct PageBinding {
    auth: HistoryAuthorizationBinding,
    channel: ChannelInstanceId,
    token: [u8; 32],
    next: Option<[u8; 32]>,
}

fn validate_page(
    edge: &EdgeFederation,
    generation: ConnectionGeneration,
    record: &HistoryEdgeRequestRecord,
    object_id: FederationHash32,
    page: &HistoryPage,
) -> Result<PageBinding, Violation> {
    let auth = codec::authorization_of(
        page.authorization()
            .map_err(|_| Violation::Codec)?
            .as_object(),
    )
    .map_err(|_| Violation::Codec)?;
    let channel = page.channel_id().map_err(|_| Violation::Codec)?;
    let token = page.snapshot_token().map_err(|_| Violation::Codec)?;
    let batch = edge
        .history
        .batches
        .get(&generation)
        .ok_or(Violation::Consistency)?;
    if batch.channel != channel
        || page.page_sequence().map_err(|_| Violation::Codec)? != batch.page
        || batch.token.is_some_and(|original| original != token)
        || batch.authorization.is_some_and(|original| original != auth)
        || record
            .original_result_object_id
            .is_some_and(|original| original != *object_id.as_bytes())
    {
        return Err(Violation::Consistency);
    }
    Ok(PageBinding {
        auth,
        channel,
        token,
        next: page.next_cursor().map_err(|_| Violation::Codec)?,
    })
}

/// The end of a read whose page is not shown.
fn expired(generation: ConnectionGeneration, mut record: HistoryEdgeRequestRecord) -> Prepared {
    record.sink_gone = true;
    Prepared {
        generation,
        record,
        action: Action::Expired,
    }
}

fn prepare_expired(
    generation: ConnectionGeneration,
    mut record: HistoryEdgeRequestRecord,
    object_id: FederationHash32,
    original: [u8; 32],
) -> Result<Prepared, Violation> {
    if record
        .original_result_object_id
        .is_some_and(|saved| saved != original)
    {
        return Err(Violation::Consistency);
    }
    record.original_result_object_id = Some(original);
    record.expired_result_object_id = Some(*object_id.as_bytes());
    record.phase = HistoryEdgePhase::Expired;
    Ok(expired(generation, record))
}

fn committed_page(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    record: HistoryEdgeRequestRecord,
    output: PageOutput,
) -> Vec<EdgeCompletion> {
    let PageOutput {
        reservation,
        answer,
        channel,
        token,
        next,
        count,
        last_sequence,
        expires,
    } = output;
    let id = RequestId::from_bytes(record.request.request_id);

    let valid = record
        .authorization
        .is_some_and(|auth| authorize(edge, context, generation, channel, auth).is_ok())
        && wall_now(context).is_ok_and(|now| now < expires);
    if !valid {
        return expire(edge, context, id, generation);
    }
    let report = context.commit_fanout(reservation);
    if report.committed_sinks != 1 {
        edge.pending.remove(&id);
        edge.history.records.remove(&id);
        edge.history.batches.remove(&generation);
        return Vec::new();
    }
    if let Some(batch) = edge.history.batches.get_mut(&generation) {
        batch.token = Some(token);
        batch.authorization = record.authorization;
        batch.page = batch.page.saturating_add(1);
        batch.count = batch.count.saturating_add(count);
        batch.last_sequence = last_sequence;
    }
    if let Some(PendingKind::Command { message, .. }) =
        edge.pending.get_mut(&id).map(|pending| &mut pending.kind)
    {
        *message.answer_mut() = answer;
    }
    finish_page(edge, context, id, generation, next)
}

fn checked_messages(
    page: &HistoryPage,
    channel: &agenc_relay_domain::ChannelNameValue,
    batch: &Batch,
) -> Result<Vec<agenc_relay_storage::history_records::HistoryMessageRecord>, Violation> {
    let messages = codec::messages_of(page, channel).map_err(|_| Violation::Codec)?;
    if messages.len() > 7
        || batch.count.saturating_add(messages.len()) > usize::from(batch.query.limit())
        || messages
            .first()
            .is_some_and(|message| message.channel_sequence <= batch.last_sequence)
    {
        return Err(Violation::Consistency);
    }
    Ok(messages)
}

/// Restored requests have no live connection. Validate their exact identity and leave
/// them unattached; retention durably records sink loss before eventual deletion.
pub(super) fn validate_restored(
    edge: &EdgeFederation,
    key: &agenc_relay_storage::StoredKey,
    value: &PersistentRecordValue,
) -> Result<(), crate::RuntimeError> {
    if value.record_kind() != HISTORY_EDGE_REQUEST_KIND {
        return Ok(());
    }
    let record = HistoryEdgeRequestRecord::decode(value.body())?;
    let mut budget = agenc_relay_federation_wire::DecodeBudget::new(2048, 64);
    let object = agenc_relay_federation_wire::SchemaObject::decode_exact(
        "FederationRequest",
        &record.request.request_object,
        &mut budget,
    )
    .map_err(|_| super::startup::invalid())?;
    let header = RequestHeader::from_object(&object).map_err(|_| super::startup::invalid())?;
    if key.as_bytes() != record.request.replay_key
        || header.replay_key.to_bytes() != record.request.replay_key
        || header.network_id != edge.config.network_id
        || header.replay_key.home_server_id != edge.config.server_id
        || header.request_id.as_bytes() != &record.request.request_id
        || header.opcode != agenc_relay_types::FederationOpcode::HistoryQuery
        || federation_object_id(&record.request.request_object).as_bytes()
            != &record.request.request_object_id
    {
        return Err(super::startup::invalid());
    }
    Ok(())
}

fn available(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    generation: ConnectionGeneration,
) -> bool {
    context.history_enabled()
        && edge
            .origins
            .get(&generation)
            .and_then(|origin| origin.session)
            .and_then(|(_, user)| context.sessions().capabilities_for_user(user))
            .is_some_and(|caps| caps.enabled("draft/chathistory") && caps.enabled("batch"))
}
