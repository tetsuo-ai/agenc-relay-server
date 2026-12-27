//! The events of the coordinator. Each changes the copy, brings the clients their lines and is
//! stored. Then the coordinator hears that it need not keep the event any more.

use agenc_relay_domain::federation::{ProjectedEvent, ProjectionKey, SessionHideKind};
use agenc_relay_federation_wire::{
    AssembledObject, DecodeBudget, EventDescriptor, EventHeader, SchemaObject, decode_event_arm,
};
use agenc_relay_storage::TableId;
use agenc_relay_storage::federation_records::projection_entry_key;
use agenc_relay_types::EventId;

use super::arrivals::Arrival;
use super::{
    EdgeCompletion, EdgeFederation, PendingCommit, Phase, Violation, ordinary_batch, render, rows,
};
use crate::RuntimeError;
use crate::connection::ConnectionGeneration;
use crate::federation::IngressCharge;
use crate::federation::codec::events::projected_event_of;
use crate::state_core::StateCoreContext;
use crate::state_core::durable::RecordWrite;

/// One event that waits to be stored.
pub(super) struct ReceivedEvent {
    pub(super) header: EventHeader,
    pub(super) projected: ProjectedEvent,
    pub(super) encoded_bytes: usize,
    /// Returned when the event is stored.
    pub(super) _charge: Option<IngressCharge>,
}

/// Receives one event object.
pub(super) fn receive(
    edge: &mut EdgeFederation,
    descriptor: EventDescriptor,
    object: &AssembledObject,
    charge: Option<IngressCharge>,
) -> Result<(), Violation> {
    if !matches!(edge.phase, Phase::Active | Phase::Origins) {
        return Err(Violation::Phase);
    }
    let mut budget = DecodeBudget::new(1 << 20, 4_096);
    let event = SchemaObject::decode_exact("FederationEvent", object.as_slice(), &mut budget)
        .map_err(|_| Violation::Codec)?;
    let header = EventHeader::from_object(&event).map_err(|_| Violation::Codec)?;
    check_header(edge, &header, &descriptor, object)?;
    let arm = decode_event_arm(&event, &mut budget).map_err(|_| Violation::Codec)?;
    let projected =
        projected_event_of(header.event_kind, &arm, &mut budget).map_err(|_| Violation::Codec)?;
    let event = ReceivedEvent {
        header,
        projected,
        encoded_bytes: object.as_slice().len(),
        _charge: charge,
    };
    edge.arrivals.push(Arrival::Event(Box::new(event)));
    Ok(())
}

/// Whether the line and the event say the same, and the event belongs to the copy of this edge.
fn check_header(
    edge: &EdgeFederation,
    header: &EventHeader,
    descriptor: &EventDescriptor,
    object: &AssembledObject,
) -> Result<(), Violation> {
    let is_addressed = header.network_id == edge.config.network_id
        && header.target_server_id == edge.config.server_id
        && descriptor.target_server_id == header.target_server_id
        && descriptor.delivery_sequence == header.delivery_sequence
        && descriptor.event_id == header.event_id
        && descriptor.object_id == object.object_id();
    if !is_addressed {
        return Err(Violation::Misaddressed);
    }
    if header.projection_generation != edge.replica.projection_generation() {
        return Err(Violation::Consistency);
    }
    Ok(())
}

/// A session of this edge's client that the coordinator ended. The client hears of it when the
/// event is stored.
#[derive(Clone, Copy)]
pub(super) struct EndedSession {
    generation: ConnectionGeneration,
    kind: SessionHideKind,
}

impl EndedSession {
    pub(super) fn of(context: &StateCoreContext, event: &ProjectedEvent) -> Option<Self> {
        let ProjectedEvent::SessionHidden { source, kind, .. } = event else {
            return None;
        };
        let generation = context.sessions().generation_for_user(source.user_id)?;
        Some(Self {
            generation,
            kind: *kind,
        })
    }
}

impl From<EndedSession> for EdgeCompletion {
    fn from(EndedSession { generation, kind }: EndedSession) -> Self {
        Self::SessionEnded { generation, kind }
    }
}

/// Stores the next events: as many as possible in one batch.
pub(super) fn store_next(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
) -> Result<(), Violation> {
    if ordinary_batch::try_stage(edge, context)? {
        return Ok(());
    }
    let Some(event) = edge.arrivals.take_event() else {
        return Ok(());
    };
    let expected = edge
        .cursor
        .map_or(Some(0), |(sequence, _)| sequence.checked_add(1));
    if expected != Some(event.header.delivery_sequence) {
        return Err(Violation::Consistency);
    }
    apply(edge, context, event.header, event.projected)
}

/// Changes the copy with one event and stores what has changed, with the lines for the clients.
fn apply(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    header: EventHeader,
    projected: ProjectedEvent,
) -> Result<(), Violation> {
    let result = apply_projection(edge, context, header, projected);
    if result.is_err() {
        edge.replica.take_back();
    }
    result
}

fn apply_projection(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    header: EventHeader,
    projected: ProjectedEvent,
) -> Result<(), Violation> {
    let outcome = edge
        .replica
        .apply(&projected, header.coordinator_state_generation)
        .map_err(|_| Violation::Consistency)?;
    let mut fanout = render::EventFanout::default();
    render::render_event(edge, context, &projected, &outcome, &mut fanout)
        .map_err(render_violation)?;
    let request = fanout.finish()?;
    let cursor = (header.delivery_sequence, header.event_id);
    let pending = PendingCommit::Event {
        cursor,
        ended: EndedSession::of(context, &projected),
        held: fanout.held,
    };
    stage_rows(
        edge,
        context,
        Some(cursor),
        pending,
        request,
        |edge, context, revision| {
            projection_writes(edge, context, revision, &outcome.upserted, &outcome.removed)
        },
    )
}

/// There may be memory for the lines of an event the next time. An event that no client can read
/// stays what it is.
const fn render_violation(error: RuntimeError) -> Violation {
    match error {
        RuntimeError::MemoryExhausted | RuntimeError::LimitExceeded => Violation::Ceiling,
        _ => Violation::Consistency,
    }
}

fn projection_writes(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    revision: u64,
    upserted: &[ProjectionKey],
    removed: &[ProjectionKey],
) -> Result<Vec<RecordWrite>, Violation> {
    let mut writes = Vec::new();
    for key in upserted {
        writes.push(rows::current_entry(edge, key, revision)?);
    }
    for key in removed {
        if let Some(write) = removal_write(edge, context, key)? {
            writes.push(write);
        }
    }
    Ok(writes)
}

/// Deletes the row of an entry, if there is one.
pub(super) fn removal_write(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    key: &ProjectionKey,
) -> Result<Option<RecordWrite>, Violation> {
    let generation = edge.replica.projection_generation();
    let stored = projection_entry_key(
        edge.config.server_id,
        generation,
        key.kind(),
        &key.primary(),
    )
    .map_err(|_| Violation::Codec)?;
    if !context.index().holds(TableId::EdgeProjection, &stored) {
        return Ok(None);
    }
    RecordWrite::delete(TableId::EdgeProjection, stored)
        .map(Some)
        .map_err(|_| Violation::Codec)
}

/// Gives storage a batch with the rows that `build` makes and with the row that says how far the
/// edge has come. `cursor` is the event of this batch, if it has one.
pub(super) fn stage_rows(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    cursor: Option<(u64, EventId)>,
    pending: PendingCommit,
    fanout: crate::state_core::fanout::FanoutRequest,
    build: impl FnOnce(&EdgeFederation, &StateCoreContext, u64) -> Result<Vec<RecordWrite>, Violation>,
) -> Result<(), Violation> {
    let plan = context
        .domain()
        .plan_account_service_checkpoint()
        .map_err(|_| Violation::Ceiling)?;
    let revision = plan.resulting_revision().get();
    let mut writes = build(edge, context, revision)?;
    writes.push(edge.peer_row(cursor.or(edge.cursor), revision)?);
    context
        .stage_durable_with_records(plan, fanout, None, writes)
        .map_err(|_| Violation::Ceiling)?;
    edge.commit = Some(pending);
    Ok(())
}
