//! The answers to `CHATHISTORY` of the clients of edges.
//!
//! The coordinator selects the messages once and gives them page by page. The storage reads the
//! text of the messages for each page. The stored result of a page only says which messages it
//! shows. When a page is asked for again, its text is read again.

mod replay;

use std::collections::BTreeMap;

use agenc_relay_crypto::{QueryCursorKey, authenticate_query_cursor};
use agenc_relay_domain::federation::{OperationKey, OriginKey, RetainedRequest};
use agenc_relay_domain::{DomainError, HistoryQuery};
use agenc_relay_federation_wire::{CanonicalEncode, federation_object_id};
use agenc_relay_storage::TableId;
use agenc_relay_storage::federation_records::request_result_key;
use agenc_relay_storage::history_records::{
    HISTORY_COORDINATOR_RESULT_KIND, HistoryCoordinatorResultRecord, HistoryPageMetadata,
    HistoryRequestIdentity, HistoryResultStatus,
};
use agenc_relay_types::{
    ChannelInstanceId, PublicErrorCode, QUERY_CURSOR_SECONDS, QUERY_SNAPSHOT_ABSOLUTE_SECONDS,
    ServerId,
};

use super::request::{self, FreshRequest};
use super::{FederationCoordinator, PendingCommit, Violation, results, retention};
use crate::bridge::{StorageReadCompletionMessage, StorageReadId};
use crate::federation::LinkId;
use crate::federation::codec::history as codec;
use crate::federation::codec::operations::{ClientCommand, FederatedOperation};
use crate::federation::codec::results::ResultArm;
use crate::state_core::StateCoreContext;
use crate::state_core::history::{HISTORY_PAGE_MESSAGES, HistorySnapshot};
use crate::state_core::session::BoundSession;

const IDLE_MILLISECONDS: u64 = QUERY_CURSOR_SECONDS * 1_000;
const TOTAL_MILLISECONDS: u64 = QUERY_SNAPSHOT_ABSOLUTE_SECONDS * 1_000;

pub(super) struct HistoryQueries {
    key: QueryCursorKey,
    nonce: [u8; 16],
    counter: u64,
    cursors: BTreeMap<[u8; 32], Selection>,
    /// The page that storage reads now.
    pending: Option<(StorageReadId, Reading)>,
    /// The stored pages that can be sent again, and the channels whose rows they show.
    pub(super) available: BTreeMap<OperationKey, ChannelInstanceId>,
}

/// What a client wants of the history of a channel.
pub(super) struct HistoryRequest {
    pub(super) bound: BoundSession,
    pub(super) wanted: Wanted,
}

pub(super) enum Wanted {
    Messages(ChannelInstanceId, HistoryQuery),
    /// The next page of an answer.
    Page([u8; 32]),
}

struct Selection {
    snapshot: HistorySnapshot,
    /// The line that asked for it.
    command: Vec<u8>,
    origin: OriginKey,
    origin_generation: u64,
    token: [u8; 32],
    offset: usize,
    page: u32,
    created: u64,
    touched: u64,
    created_wall: u64,
}

struct Reading {
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    record: HistoryCoordinatorResultRecord,
    selection: Option<Selection>,
    replay_snapshot: Option<HistorySnapshot>,
    replay: bool,
    terminal_transition: bool,
}

pub(super) struct Prepared {
    reading: Reading,
    bytes: Vec<u8>,
    /// The results that go with a fresh request, because the edge has them.
    received: Vec<OperationKey>,
    _permit: Option<crate::budget::MemoryPermit>,
}

impl HistoryQueries {
    pub(super) fn new(key: [u8; 32], nonce: [u8; 16]) -> Self {
        Self {
            key: QueryCursorKey::from_bytes(key),
            nonce,
            counter: 0,
            cursors: BTreeMap::new(),
            pending: None,
            available: BTreeMap::new(),
        }
    }

    pub(super) fn busy(&self) -> bool {
        self.pending.is_some()
    }

    /// How many answers have a rest that a client can ask for.
    #[cfg(test)]
    pub(super) fn kept(&self) -> usize {
        self.cursors.len()
    }

    pub(super) fn owns(&self, read: StorageReadId) -> bool {
        let pending = self.pending.as_ref();
        pending.is_some_and(|(id, _)| *id == read)
    }

    pub(super) fn expire(&mut self, now: u64) {
        self.cursors.retain(|_, selection| {
            now.saturating_sub(selection.created) < TOTAL_MILLISECONDS
                && now.saturating_sub(selection.touched) < IDLE_MILLISECONDS
        });
    }

    /// Drops what is left of the answer to a connection.
    pub(super) fn forget(&mut self, connection: &OriginKey) {
        self.cursors
            .retain(|_, selection| selection.origin != *connection);
    }

    fn cursor(&mut self, selection: &Selection) -> Result<[u8; 32], Violation> {
        self.counter = self.counter.checked_add(1).ok_or(Violation::Ceiling)?;
        let authorization = codec::authorization_object(selection.snapshot.authorization)
            .and_then(|value| value.encode_canonical())
            .map_err(|_| Violation::Codec)?;
        let mut binding = Vec::with_capacity(512);
        binding.extend_from_slice(b"history\0");
        binding.extend_from_slice(&self.nonce);
        binding.extend_from_slice(&self.counter.to_be_bytes());
        binding.extend_from_slice(selection.origin.home_server_id.as_bytes());
        binding.extend_from_slice(selection.origin.server_incarnation.as_bytes());
        binding.extend_from_slice(selection.origin.origin_id.as_bytes());
        binding.extend_from_slice(&selection.origin_generation.to_be_bytes());
        binding.extend_from_slice(selection.snapshot.channel_id.as_bytes());
        binding.extend_from_slice(&selection.token);
        binding.extend_from_slice(&selection.snapshot.snapshot_state_generation.to_be_bytes());
        binding.extend_from_slice(&selection.page.to_be_bytes());
        binding.extend_from_slice(authorization.as_slice());
        binding.extend_from_slice(&selection.command);
        authenticate_query_cursor(&self.key, &binding)
            .map(|mac| *mac.expose_for_storage())
            .map_err(|_| Violation::Codec)
    }
}

impl FederationCoordinator {
    /// Drops the answers that nobody goes on reading, for their places are few, and goes on with
    /// all that had to wait.
    pub(crate) fn minute_is_over(&mut self, context: &mut StateCoreContext) {
        self.history.expire(context.now().get());
        self.continue_work(context);
    }
}

pub(super) fn begin(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
    request: HistoryRequest,
    operation: ClientCommand,
) -> Result<(), Violation> {
    coordinator.history.expire(context.now().get());
    let command = operation.line.as_bytes().to_vec();
    let bound = request.bound;
    let selection = match request.wanted {
        Wanted::Messages(channel, query) => {
            match select(
                coordinator,
                context,
                &fresh,
                bound,
                command,
                (channel, query),
            ) {
                Ok(selection) => selection,
                Err(error) => {
                    return request::finish_failed(coordinator, context, link, peer, fresh, error);
                }
            }
        }
        Wanted::Page(cursor) => {
            match next_selection(coordinator, &fresh, bound, &command, cursor) {
                Some(selection) => selection,
                None => return expired(coordinator, context, link, peer, fresh),
            }
        }
    };
    let request_object = fresh
        .header
        .build(
            &FederatedOperation::Command(operation)
                .to_object()
                .map_err(|_| Violation::Codec)?,
        )
        .and_then(|object| object.encode_canonical())
        .map_err(|_| Violation::Codec)?;
    if federation_object_id(request_object.as_slice()) != fresh.request_object_id {
        return Err(Violation::Codec);
    }
    let record = record_for(
        coordinator,
        &fresh,
        &selection,
        request_object.as_slice().to_vec(),
    )?;
    let reading = Reading {
        link,
        peer,
        fresh,
        record,
        selection: Some(selection),
        replay_snapshot: None,
        replay: false,
        terminal_transition: false,
    };
    read_or_prepare(coordinator, context, reading)
}

/// The messages can no longer be read as they were selected.
fn expired(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    fresh: FreshRequest,
) -> Result<(), Violation> {
    let arm = ResultArm::Failed(PublicErrorCode::QUERYEXPIRED);
    request::finish_without_plan(coordinator, context, link, peer, fresh, arm, Vec::new())
}

/// The selection that a cursor goes on with, if it belongs to this command.
fn next_selection(
    coordinator: &mut FederationCoordinator,
    fresh: &FreshRequest,
    bound: BoundSession,
    command: &[u8],
    cursor: [u8; 32],
) -> Option<Selection> {
    let selection = coordinator.history.cursors.get(&cursor)?;
    let belongs = selection.origin == fresh.key.origin
        && selection.origin_generation == fresh.key.generation
        && selection.command == command
        && selection.snapshot.authorization.session_id == *bound.session_id.as_bytes();
    if !belongs {
        return None;
    }
    coordinator.history.cursors.remove(&cursor)
}

/// Selects the messages that a command asks for. A client that asks anew waits for no other
/// answer.
fn select(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    fresh: &FreshRequest,
    bound: BoundSession,
    command: Vec<u8>,
    wanted: (ChannelInstanceId, HistoryQuery),
) -> Result<Selection, DomainError> {
    coordinator.history.forget(&fresh.key.origin);
    let snapshot = context
        .history_select(bound, wanted.0, wanted.1)
        .map_err(|_| DomainError::ServerBusy)?;
    let token = context.random().map_err(|_| DomainError::ServerBusy)?;
    let now = context.now().get();
    let created_wall = wall_milliseconds(context).map_err(|_| DomainError::WallClockUnavailable)?;
    Ok(Selection {
        snapshot,
        command,
        origin: fresh.key.origin,
        origin_generation: fresh.key.generation,
        token,
        offset: 0,
        page: 0,
        created: now,
        touched: now,
        created_wall,
    })
}

fn record_for(
    coordinator: &mut FederationCoordinator,
    fresh: &FreshRequest,
    selection: &Selection,
    request_object: Vec<u8>,
) -> Result<HistoryCoordinatorResultRecord, Violation> {
    let end = selection
        .offset
        .saturating_add(HISTORY_PAGE_MESSAGES)
        .min(selection.snapshot.references().len());
    let next_cursor = if end < selection.snapshot.references().len() {
        Some(coordinator.history.cursor(selection)?)
    } else {
        None
    };
    Ok(HistoryCoordinatorResultRecord {
        request: HistoryRequestIdentity {
            replay_key: fresh.header.replay_key.to_bytes(),
            request_id: *fresh.header.request_id.as_bytes(),
            request_object_id: *fresh.request_object_id.as_bytes(),
            request_object,
        },
        original_result_object_id: [0; 32],
        status: HistoryResultStatus::Available,
        page: HistoryPageMetadata {
            authorization: selection.snapshot.authorization,
            channel_id: *selection.snapshot.channel_id.as_bytes(),
            channel_name: selection.snapshot.channel_name.presentation().to_owned(),
            snapshot_token: selection.token,
            state_cut: selection.snapshot.snapshot_state_generation,
            page_sequence: selection.page,
            next_cursor,
            selected: selection
                .snapshot
                .references()
                .get(selection.offset..end)
                .ok_or(Violation::Codec)?
                .to_vec(),
            created_unix_milliseconds: selection.created_wall,
            deadline_unix_milliseconds: selection
                .created_wall
                .checked_add(TOTAL_MILLISECONDS)
                .ok_or(Violation::Ceiling)?,
        },
    })
}

fn snapshot(reading: &Reading) -> Result<&HistorySnapshot, Violation> {
    reading
        .selection
        .as_ref()
        .map(|selection| &selection.snapshot)
        .or(reading.replay_snapshot.as_ref())
        .ok_or(Violation::Codec)
}

fn page_positions(
    reading: &Reading,
) -> Result<Vec<agenc_relay_domain::HistoryPosition>, Violation> {
    reading
        .record
        .page
        .selected
        .iter()
        .map(|row| {
            agenc_relay_domain::HistoryPosition::new(
                row.channel_sequence,
                agenc_relay_types::MessageId::from_bytes(row.message_id),
                row.received_unix_milliseconds,
            )
            .map_err(|_| Violation::Codec)
        })
        .collect()
}

fn read_or_prepare(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    reading: Reading,
) -> Result<(), Violation> {
    let positions = page_positions(&reading)?;
    if positions.is_empty() {
        return prepare(coordinator, context, reading, None);
    }
    let Ok(read) = context.history_read(snapshot(&reading)?, &positions) else {
        return give_up(coordinator, context, reading);
    };
    coordinator.history.pending = Some((read, reading));
    Ok(())
}

/// Answers that a page can no longer be read.
fn give_up(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    reading: Reading,
) -> Result<(), Violation> {
    if reading.replay {
        return replay::expire(coordinator, context, reading);
    }
    let Reading {
        link, peer, fresh, ..
    } = reading;
    expired(coordinator, context, link, peer, fresh)
}

/// Storage does not take a page. The client hears that it cannot be read, if storage takes that.
fn give_up_unstored(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    prepared: Prepared,
) -> Result<(), Violation> {
    if prepared.reading.replay {
        return Err(Violation::Ceiling);
    }
    give_up(coordinator, context, prepared.reading)
}

/// Storage has refused the batch of a page.
pub(super) fn rejected(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    prepared: Prepared,
) {
    let (link, peer) = (prepared.reading.link, prepared.reading.peer);
    if give_up_unstored(coordinator, context, prepared).is_err() {
        coordinator.retire_link(context, link, peer);
    }
}

pub(super) fn read_completed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    message: StorageReadCompletionMessage,
) {
    let Some((_, reading)) = coordinator.history.pending.take() else {
        return;
    };
    let positions = page_positions(&reading);
    let materialized = positions.and_then(|positions| {
        let result = message.result.as_ref().map_err(|_| Violation::Codec)?;
        context
            .history_materialize(snapshot(&reading)?, &positions, result)
            .map_err(|_| Violation::Codec)
    });
    let link = reading.link;
    let peer = reading.peer;
    let result = match materialized {
        Ok(materialized) => prepare(coordinator, context, reading, Some(materialized)),
        Err(_) => give_up(coordinator, context, reading),
    };
    if let Err(violation) = result {
        coordinator.fail_link(context, link, peer, violation);
    }
}

fn prepare(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    mut reading: Reading,
    materialized: Option<crate::state_core::history::HistoryMaterialized>,
) -> Result<(), Violation> {
    let messages = materialized
        .as_ref()
        .map_or(&[][..], |materialized| materialized.messages());
    let arm = ResultArm::HistoryPage(
        codec::page_object(&reading.record.page, messages).map_err(|_| Violation::Codec)?,
    );
    let bytes = request::encode_result(coordinator, &reading.fresh, &arm, Vec::new())?;
    let digest = *federation_object_id(&bytes).as_bytes();
    if reading.replay {
        if digest != reading.record.original_result_object_id {
            return replay::expire(coordinator, context, reading);
        }
        let Reading {
            link, peer, fresh, ..
        } = reading;
        results::send(coordinator, context, (link, peer), fresh.descriptor, bytes);
        return Ok(());
    }
    reading.record.original_result_object_id = digest;
    let permit = materialized.map(|page| page.into_permit());
    let received = retention::received(coordinator, &reading.fresh.header);
    stage(
        coordinator,
        context,
        Prepared {
            reading,
            bytes,
            received,
            _permit: permit,
        },
    )
}

fn stage(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    prepared: Prepared,
) -> Result<(), Violation> {
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let reading = &prepared.reading;
    let mut writes = vec![request::row(
        TableId::RequestResult,
        HISTORY_COORDINATOR_RESULT_KIND,
        request_result_key(reading.record.request.replay_key).map_err(|_| Violation::Codec)?,
        revision,
        reading.record.encode().map_err(|_| Violation::Codec)?,
    )?];
    if !reading.replay {
        writes.push(super::origin::advanced_row(
            coordinator,
            reading.fresh.key.origin,
            reading
                .fresh
                .key
                .sequence
                .checked_add(1)
                .ok_or(Violation::Ceiling)?,
            revision,
        )?);
    }
    for result in &prepared.received {
        writes.push(retention::deletion(result)?);
    }
    let fanout = crate::state_core::fanout::FanoutRequest::empty();
    let staged = context.stage_durable_with_records(plan, fanout, None, writes);
    if staged.is_err() {
        return give_up_unstored(coordinator, context, prepared);
    }
    coordinator.pending = Some(PendingCommit::History(Box::new(prepared)));
    Ok(())
}

pub(super) fn committed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    prepared: Prepared,
) {
    let Prepared {
        mut reading,
        bytes,
        received,
        _permit,
    } = prepared;
    retention::deleted(coordinator, context, &received);
    if !reading.replay {
        let _ = coordinator
            .origins
            .commit_request(reading.fresh.key, reading.fresh.header.request_id);
        coordinator.retained.insert(
            reading.fresh.key,
            RetainedRequest {
                request_id: reading.fresh.header.request_id,
                request_object_id: *reading.fresh.request_object_id.as_bytes(),
            },
        );
        coordinator.counters.requests_committed =
            coordinator.counters.requests_committed.saturating_add(1);
    }
    let channel = ChannelInstanceId::from_bytes(reading.record.page.channel_id);
    let counted = if !reading.replay {
        coordinator
            .history
            .available
            .insert(reading.fresh.key, channel);
        context.history_result_retained(channel, true).is_ok()
    } else if reading.terminal_transition {
        page_released(coordinator, context, &reading.fresh.key)
    } else {
        true
    };
    if !counted {
        coordinator.fail_link(context, reading.link, reading.peer, Violation::Codec);
        return;
    }
    if reading.record.status == HistoryResultStatus::Available
        && snapshot(&reading).is_ok_and(|snapshot| context.history_recheck(snapshot).is_err())
    {
        // The record stays as it is: should the edge ask again, this is found out once more.
        let Reading { link, peer, .. } = reading;
        match replay::terminal_bytes(coordinator, &reading) {
            Ok(bytes) => {
                let descriptor = reading.fresh.descriptor;
                results::send(coordinator, context, (link, peer), descriptor, bytes);
            }
            Err(violation) => coordinator.fail_link(context, link, peer, violation),
        }
        return;
    }
    if let (Some(cursor), Some(mut selection)) =
        (reading.record.page.next_cursor, reading.selection.take())
    {
        selection.offset = selection
            .offset
            .saturating_add(reading.record.page.selected.len());
        selection.page = selection.page.saturating_add(1);
        selection.touched = context.now().get();
        coordinator.history.cursors.insert(cursor, selection);
    }
    let Reading {
        link, peer, fresh, ..
    } = reading;
    results::send(coordinator, context, (link, peer), fresh.descriptor, bytes);
}

fn wall_milliseconds(context: &StateCoreContext) -> Result<u64, Violation> {
    let wall = context.utc_milliseconds();
    Ok(wall.map_err(|_| Violation::Ceiling)?.get())
}

pub(super) use replay::restore;

/// A stored page is gone or shows no rows any more. Returns whether the count of the pages of its
/// channel is right.
pub(super) fn page_released(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    page: &OperationKey,
) -> bool {
    let channel = coordinator.history.available.remove(page);
    channel.is_none_or(|channel| context.history_result_retained(channel, false).is_ok())
}
