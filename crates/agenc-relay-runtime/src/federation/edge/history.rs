//! History reads for the clients of this edge.
//!
//! The coordinator is asked for one page after the other, as for every long answer. The edge checks
//! that a page continues the read and that its reader may still see it.

#[cfg(test)]
#[path = "history/tests/history.rs"]
mod tests;

use std::collections::BTreeMap;

use agenc_relay_client_wire::{ParsedMessage, WireMessage};
use agenc_relay_domain::{
    ChannelNameValue, DomainError, HistoryPolicy, MAX_HISTORY_RESULTS, PersistencePolicy,
    Visibility,
};
use agenc_relay_federation_wire::HistoryPage;
use agenc_relay_storage::history_records::{HistoryAuthorizationBinding, HistoryMessageRecord};
use agenc_relay_types::{ChannelInstanceId, PublicErrorCode, RequestId, UserId};

use super::request::{self, PendingKind};
use super::{EdgeFederation, Phase, Violation};
use crate::connection::ConnectionGeneration;
use crate::federation::codec::history as codec;
use crate::federation::codec::operations::{ClientCommand, FederatedOperation};
use crate::federation::codec::results::ResultArm;
use crate::state_core::StateCoreContext;
use crate::state_core::history::HISTORY_PAGE_MESSAGES;

/// How far each client has read. A client has one read at a time.
#[derive(Default)]
pub(super) struct HistoryRequests {
    reads: BTreeMap<ConnectionGeneration, Read>,
}

/// One read, from its first page to its last.
#[derive(Default)]
struct Read {
    /// The first page names the channel, and its token and authorization.
    channel: Option<ChannelInstanceId>,
    token: Option<[u8; 32]>,
    authorization: Option<HistoryAuthorizationBinding>,
    page: u32,
    count: usize,
    last_sequence: u64,
}

/// What a page says about itself.
struct Page {
    authorization: HistoryAuthorizationBinding,
    channel: ChannelInstanceId,
    channel_name: ChannelNameValue,
    token: [u8; 32],
    next: Option<[u8; 32]>,
}

/// Asks the coordinator for the next page of a read. Without a cursor it begins a new one.
pub(super) fn ask(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    generation: ConnectionGeneration,
    message: Box<ParsedMessage>,
    command: ClientCommand,
) -> Result<(), (Box<ParsedMessage>, DomainError)> {
    let is_new = command.cursor.is_none();
    let operation = FederatedOperation::Command(command);
    let Ok(prepared) = request::prepare_request(edge, context, generation, &operation) else {
        return Err((message, DomainError::InvariantViolation));
    };
    if is_new {
        edge.history.reads.insert(generation, Read::default());
    }
    let kind = PendingKind::History { message };
    request::register_request(edge, context, generation, prepared, kind);
    Ok(())
}

/// Turns the coordinator's answer to the request for a page into one like that to any other
/// command.
pub(super) fn receive(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    id: RequestId,
    (arm, lines): (ResultArm, Vec<WireMessage>),
) -> Result<(ResultArm, Vec<WireMessage>), Violation> {
    let pending = edge.pending.get(&id).ok_or(Violation::Consistency)?;
    let generation = pending.generation;
    let shown = match arm {
        ResultArm::HistoryPage(page) => show(edge, context, id, generation, &page)?,
        ResultArm::HistoryExpired { .. } => None,
        ResultArm::Failed(_) | ResultArm::Answered => Some((arm, lines)),
        _ => return Err(Violation::Consistency),
    };
    let expired = ResultArm::Failed(PublicErrorCode::QUERYEXPIRED);
    let (arm, lines) = shown.unwrap_or((expired, Vec::new()));
    let goes_on = matches!(
        arm,
        ResultArm::ReplyPage {
            next_cursor: Some(_),
            ..
        }
    );
    if !goes_on {
        forget(edge, generation);
    }
    Ok((arm, lines))
}

/// The lines of a page, if its reader may still see it.
fn show(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    id: RequestId,
    generation: ConnectionGeneration,
    object: &HistoryPage,
) -> Result<Option<(ResultArm, Vec<WireMessage>)>, Violation> {
    let read = edge.history.reads.get(&generation);
    let read = read.ok_or(Violation::Consistency)?;
    let page = read_page(read, object)?;
    if !may_read(edge, context, generation, &page)? {
        return Ok(None);
    }
    let messages = messages_of(object, &page, read)?;
    let Some(lines) = lines_of(context, &page, &messages) else {
        return Ok(None);
    };
    let arm = ResultArm::ReplyPage {
        snapshot_token: page.token,
        page_sequence: read.page,
        next_cursor: page.next,
    };
    name_channel(edge, id, &page.channel_name)?;
    note_page(edge, generation, &page, &messages);
    Ok(Some((arm, lines)))
}

/// Reads what the page says about itself, which has to continue the read.
fn read_page(last: &Read, page: &HistoryPage) -> Result<Page, Violation> {
    let codec = |_| Violation::Codec;
    let authorization =
        codec::authorization_of(page.authorization().map_err(codec)?).map_err(codec)?;
    let channel_name = crate::federation::codec::channel_name_of(
        agenc_relay_federation_wire::access::structure(page.as_object(), "channel_name")
            .map_err(codec)?,
    )
    .map_err(|_| Violation::Codec)?;
    let read = Page {
        authorization,
        channel: page.channel_id().map_err(codec)?,
        channel_name,
        token: page.snapshot_token().map_err(codec)?,
        next: page.next_cursor().map_err(codec)?,
    };
    let continues = last.channel.is_none_or(|channel| channel == read.channel)
        && page.page_sequence().map_err(codec)? == last.page
        && last.token.is_none_or(|token| token == read.token)
        && last
            .authorization
            .is_none_or(|authorization| authorization == read.authorization);
    if continues {
        Ok(read)
    } else {
        Err(Violation::Consistency)
    }
}

fn messages_of(
    page: &HistoryPage,
    read: &Page,
    last: &Read,
) -> Result<Vec<HistoryMessageRecord>, Violation> {
    let messages = codec::messages_of(page, &read.channel_name).map_err(|_| Violation::Codec)?;
    if messages.len() > HISTORY_PAGE_MESSAGES
        || last.count.saturating_add(messages.len()) > usize::from(MAX_HISTORY_RESULTS)
        || messages
            .first()
            .is_some_and(|message| message.channel_sequence <= last.last_sequence)
    {
        return Err(Violation::Consistency);
    }
    Ok(messages)
}

/// The messages as their reader sees them, if it is still there.
fn lines_of(
    context: &StateCoreContext,
    page: &Page,
    messages: &[HistoryMessageRecord],
) -> Option<Vec<WireMessage>> {
    let reader = UserId::from_bytes(page.authorization.user_id);
    let capabilities = context.sessions().capabilities_for_user(reader)?;
    crate::history_render::lines(capabilities, &page.channel_name, messages).ok()
}

/// The batch of the answer names the channel.
fn name_channel(
    edge: &mut EdgeFederation,
    id: RequestId,
    channel: &ChannelNameValue,
) -> Result<(), Violation> {
    let pending = edge.pending.get_mut(&id).ok_or(Violation::Consistency)?;
    let PendingKind::History { message } = &mut pending.kind else {
        return Err(Violation::Consistency);
    };
    message.answer_mut().show_history(channel.presentation());
    Ok(())
}

/// Whether the reader may still see what the coordinator has read for it. The coordinator alone
/// knows the time, so the clock of the edge does not count.
fn may_read(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    generation: ConnectionGeneration,
    page: &Page,
) -> Result<bool, Violation> {
    if edge.phase != Phase::Active || !context.history_enabled() {
        return Ok(false);
    }
    let reader = &page.authorization;
    let (session_id, user_id) = edge
        .origins
        .get(&generation)
        .and_then(|origin| origin.session)
        .ok_or(Violation::Consistency)?;
    if session_id.as_bytes() != &reader.session_id || user_id.as_bytes() != &reader.user_id {
        return Err(Violation::Consistency);
    }
    Ok(has_account(edge, user_id, reader)?
        && is_member(edge, user_id, page.channel, reader.membership_revision))
}

fn has_account(
    edge: &EdgeFederation,
    user_id: UserId,
    reader: &HistoryAuthorizationBinding,
) -> Result<bool, Violation> {
    let expected = reader
        .account_id
        .map(|account| agenc_relay_types::AccountId::parse_wire_bytes(&account))
        .transpose()
        .map_err(|_| Violation::Consistency)?
        .map(|account| (account, reader.account_session_generation));
    Ok(edge.replica.session(user_id).is_some_and(|session| {
        let account = session
            .account
            .map(|(account, generation)| (account, generation.get()));
        account == expected
    }))
}

fn is_member(
    edge: &EdgeFederation,
    user_id: UserId,
    channel: ChannelInstanceId,
    revision: u64,
) -> bool {
    let membership = edge.replica.membership(channel, user_id);
    membership.is_some_and(|membership| membership.membership_revision.get() == revision)
        && edge.replica.channel(channel).is_some_and(|channel| {
            channel.visibility == Visibility::Listed
                && channel.persistence == PersistencePolicy::Registered
                && channel.history != HistoryPolicy::Off
        })
}

fn note_page(
    edge: &mut EdgeFederation,
    generation: ConnectionGeneration,
    page: &Page,
    messages: &[HistoryMessageRecord],
) {
    if let Some(read) = edge.history.reads.get_mut(&generation) {
        read.channel = Some(page.channel);
        read.token = Some(page.token);
        read.authorization = Some(page.authorization);
        read.page = read.page.saturating_add(1);
        read.count = read.count.saturating_add(messages.len());
        read.last_sequence = messages
            .last()
            .map_or(read.last_sequence, |message| message.channel_sequence);
    }
}

/// Forgets the connection's read.
pub(super) fn forget(edge: &mut EdgeFederation, generation: ConnectionGeneration) {
    edge.history.reads.remove(&generation);
}
