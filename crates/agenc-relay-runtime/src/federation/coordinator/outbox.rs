//! The events of an edge.
//!
//! An event is a row of the outbox from the batch that made it until the edge has stored it. It
//! goes over the link as soon as its batch is stored. If the link has no room then, this event
//! and all later ones follow from the outbox as room comes, like those that a link has missed.

use std::collections::VecDeque;

use agenc_relay_federation_wire::{
    DecodeBudget, DeliveryCursor, EventDescriptor, EventHeader, FederationFrame, FederationHash32,
    SchemaObject, federation_object_id,
};
use agenc_relay_storage::federation_records::{
    OutboxEventRecord, OutboxKeyParts, outbox_key, outbox_range, parse_outbox_key,
};
use agenc_relay_storage::{PersistentRecordValue, ReadPlan, ReadRecord, StoredKey, TableId};
use agenc_relay_types::{EventId, ServerId};

use super::{FederationCoordinator, PendingCommit, Violation, results, send_object, snapshot};
use crate::RuntimeError;
use crate::bridge::{StorageReadCompletionMessage, StorageReadId};
use crate::federation::LinkId;
use crate::state_core::StateCoreContext;
use crate::state_core::durable::RecordWrite;
use crate::state_core::projector::{OutboundEvent, OutboxBudget};
use crate::state_core::reconstruct::{invalid_encoding, stale_state};

/// The most events that one storage read brings from the outbox, and the most bytes. A link with
/// room for something has room for a page.
const PAGE_ROWS: u16 = 256;
const PAGE_BYTES: usize = 1 << 20;
/// The most events of one edge whose rows go with one batch, and the most bytes of these events.
/// One batch can have such deletions for all edges.
const MAX_DELETED: usize = 256;
const MAX_DELETED_BYTES: u64 = 131_072;
/// So many rows are deleted even while others wait for the storage.
const MANY_DELETABLE: u64 = 128;

/// The events of one edge whose rows exist, and how far the edge has come.
#[derive(Default)]
pub(super) struct OutboxState {
    /// Sequence, name and size of each event, in their order and without a gap.
    pub(super) unacked: VecDeque<(u64, EventId, u64)>,
    pub(super) unacked_bytes: u64,
    /// The last event whose row is deleted.
    pub(super) cursor: Option<(u64, EventId)>,
    /// The last event that the edge has stored. The rows up to it are deleted next.
    pub(super) stored: Option<u64>,
    /// The edge cannot go on from its last event. Nothing more is kept until it has a snapshot.
    pub(super) snapshot_required: bool,
    /// The storage does not know yet that the edge needs a snapshot.
    pub(super) dirty: bool,
    /// The sequence of the next event.
    pub(super) reserved_next: u64,
}

/// How the events reach an edge.
#[derive(Default)]
pub(super) enum Delivery {
    /// Not at all. The link has not resumed, or there is none.
    #[default]
    Stopped,
    /// From the outbox, beginning with this event.
    FromOutbox {
        next: u64,
        read: Option<StorageReadId>,
    },
    /// As soon as their batch is stored.
    Live,
}

impl Delivery {
    fn awaits(&self, read_id: StorageReadId) -> bool {
        matches!(self, Self::FromOutbox { read: Some(read), .. } if *read == read_id)
    }

    /// Whether the next events are taken from the outbox when the link has room.
    pub(super) const fn awaits_room(&self) -> bool {
        matches!(self, Self::FromOutbox { read: None, .. })
    }

    /// Whether the link has carried this event.
    const fn has_sent(&self, sequence: u64) -> bool {
        match self {
            Self::Stopped => false,
            Self::FromOutbox { next, .. } => sequence < *next,
            Self::Live => true,
        }
    }
}

impl OutboxState {
    /// The event with this sequence, if its row exists.
    fn event(&self, sequence: u64) -> Option<(u64, EventId, u64)> {
        let (first, ..) = self.unacked.front()?;
        let offset = usize::try_from(sequence.checked_sub(*first)?).ok()?;
        self.unacked.get(offset).copied()
    }

    fn push(&mut self, sequence: u64, event_id: EventId, bytes: u64) {
        self.unacked.push_back((sequence, event_id, bytes));
        self.unacked_bytes = self.unacked_bytes.saturating_add(bytes);
    }

    /// Whether the events are more than the configuration allows an edge.
    fn exceeds(&self, config: &super::CoordinatorConfig) -> bool {
        u64::try_from(self.unacked.len()).unwrap_or(u64::MAX) > config.outbox_objects_per_edge
            || self.unacked_bytes > config.outbox_bytes_per_edge
    }

    /// The edge has stored all events up to this one. Returns whether it is one of them.
    fn acknowledge(&mut self, sequence: u64, event_id: EventId) -> bool {
        if self.cursor == Some((sequence, event_id)) {
            return true;
        }
        let is_known = self
            .event(sequence)
            .is_some_and(|(_, id, _)| id == event_id);
        if is_known {
            self.stored = self.stored.max(Some(sequence));
        }
        is_known
    }

    /// The event after the cursor of an edge that resumes. There is none if its events are gone.
    fn after(&mut self, cursor: DeliveryCursor) -> Option<u64> {
        let stored = self.stored.or(self.cursor.map(|(sequence, _)| sequence));
        match cursor {
            DeliveryCursor::Empty => stored.is_none().then_some(0),
            DeliveryCursor::At {
                delivery_sequence,
                event_id,
            } if Some(delivery_sequence) >= stored
                && self.acknowledge(delivery_sequence, event_id) =>
            {
                delivery_sequence.checked_add(1)
            }
            DeliveryCursor::At { .. } => None,
        }
    }

    /// The last event whose row the next batch deletes.
    pub(super) fn deletable(&self) -> Option<(u64, EventId)> {
        let stored = self.stored?;
        let mut last = None;
        let mut total = 0_u64;
        for (sequence, event_id, bytes) in self.unacked.iter().take(MAX_DELETED) {
            total = total.saturating_add(*bytes);
            let is_full = last.is_some() && total > MAX_DELETED_BYTES;
            if *sequence > stored || is_full {
                break;
            }
            last = Some((*sequence, *event_id));
        }
        last
    }

    /// Whether so many rows can go that they shall not wait for a quiet moment.
    pub(super) fn has_many_deletable(&self) -> bool {
        let first = self.unacked.front().map(|(sequence, ..)| *sequence);
        self.stored
            .zip(first)
            .is_some_and(|(last, first)| last.saturating_sub(first) >= MANY_DELETABLE)
    }

    /// The rows up to this event are deleted.
    pub(super) fn deleted(&mut self, last: (u64, EventId)) {
        while let Some((_, _, bytes)) = self
            .unacked
            .pop_front_if(|(sequence, ..)| *sequence <= last.0)
        {
            self.unacked_bytes = self.unacked_bytes.saturating_sub(bytes);
        }
        self.cursor = Some(last);
    }

    /// Takes in a row that the last run has left.
    pub(super) fn restore(
        &mut self,
        sequence: u64,
        event: &OutboxEventRecord,
        config: &super::CoordinatorConfig,
    ) -> Result<(), RuntimeError> {
        let next = sequence.checked_add(1).ok_or(RuntimeError::Overflow)?;
        self.reserved_next = self.reserved_next.max(next);
        if self.snapshot_required {
            return Ok(());
        }
        let last = self.unacked.back().map(|(sequence, ..)| *sequence);
        let expected = last
            .or(self.cursor.map(|(sequence, _)| sequence))
            .map_or(Some(0), |sequence| sequence.checked_add(1));
        if expected != Some(sequence) {
            return Err(stale_state());
        }
        let bytes = u64::try_from(event.event_object.len()).map_err(|_| RuntimeError::Overflow)?;
        self.push(sequence, EventId::from_bytes(event.event_id), bytes);
        if self.exceeds(config) {
            self.snapshot_required = true;
            self.dirty = true;
        }
        Ok(())
    }
}

/// An edge says which events it has stored.
pub(super) fn acknowledged(
    coordinator: &mut FederationCoordinator,
    peer: ServerId,
    sequence: u64,
    event_id: EventId,
) -> Result<(), Violation> {
    let state = coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?;
    if state.delivery.has_sent(sequence) && state.outbox.acknowledge(sequence, event_id) {
        Ok(())
    } else {
        Err(Violation::Acknowledgement)
    }
}

/// An edge begins a link by saying how far it has come. If the events after that are gone, it gets
/// a snapshot.
pub(super) fn resume(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    link: LinkId,
    peer: ServerId,
    generation: u64,
    cursor: DeliveryCursor,
) -> Result<(), Violation> {
    let state = coordinator
        .peers
        .get_mut(&peer)
        .ok_or(Violation::Misaddressed)?;
    let snapshot = state.snapshot.as_ref();
    let has_begun = snapshot.is_some_and(|snapshot| snapshot.link == link);
    if has_begun || !matches!(state.delivery, Delivery::Stopped) {
        return Err(Violation::Phase);
    }
    let is_current = generation == state.projection_generation
        && snapshot.is_none()
        && !state.outbox.snapshot_required;
    let Some(next) = is_current.then(|| state.outbox.after(cursor)).flatten() else {
        return snapshot::begin(coordinator, context, link, peer, generation);
    };
    let frame = FederationFrame::ResumeOk {
        edge_server_id: peer,
        projection_generation: generation,
        next_delivery_sequence: next,
    };
    if coordinator.send_frame(context, link, peer, &frame) {
        send_from(coordinator, context, peer, next);
    }
    Ok(())
}

/// Sends the events of a batch that is stored, each as soon as those before it have left.
pub(super) fn deliver(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    events: Vec<OutboundEvent>,
) {
    apply_fences(coordinator, context);
    for event in events {
        if keep(coordinator, &event) {
            send_live(coordinator, context, &event);
        }
    }
}

/// Keeps an event until the edge has stored it. Returns `false` if nobody can use it.
fn keep(coordinator: &mut FederationCoordinator, event: &OutboundEvent) -> bool {
    let state = coordinator.peers.get_mut(&event.target);
    let generation = event.projection_generation;
    let Some(state) = state.filter(|state| state.projection_generation == generation) else {
        return false;
    };
    let bytes = u64::try_from(event.encoded.len()).unwrap_or(u64::MAX);
    let outbox = &mut state.outbox;
    outbox.push(event.delivery_sequence, event.event_id, bytes);
    outbox.reserved_next = event.delivery_sequence.saturating_add(1);
    true
}

fn send_live(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    event: &OutboundEvent,
) {
    let Some(state) = coordinator.peers.get_mut(&event.target) else {
        return;
    };
    let Some(live) = state
        .live
        .as_ref()
        .filter(|_| matches!(state.delivery, Delivery::Live))
    else {
        return;
    };
    if !live.handle.has_room() {
        state.delivery = Delivery::FromOutbox {
            next: event.delivery_sequence,
            read: None,
        };
        return;
    }
    let descriptor = EventDescriptor {
        target_server_id: event.target,
        delivery_sequence: event.delivery_sequence,
        event_id: event.event_id,
        object_id: event.object_id,
    };
    send(coordinator, context, descriptor, &event.encoded);
}

/// Sends one event over the live link of its edge. Returns whether it is still alive.
fn send(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    descriptor: EventDescriptor,
    encoded: &[u8],
) -> bool {
    let peer = descriptor.target_server_id;
    let Some(live) = coordinator
        .peers
        .get(&peer)
        .and_then(|state| state.live.as_ref())
    else {
        return false;
    };
    let link = live.link;
    let sent = send_object(
        &live.handle,
        &coordinator.config.server_name,
        encoded,
        |fragment| FederationFrame::Event {
            descriptor,
            fragment,
        },
    );
    match sent {
        Ok(()) => {
            coordinator.counters.events_sent = coordinator.counters.events_sent.saturating_add(1);
            true
        }
        Err(failure) => {
            coordinator.send_failed(context, link, peer, failure);
            false
        }
    }
}

/// Sends the events from the outbox, beginning with this one.
pub(super) fn send_from(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    next: u64,
) {
    if let Some(state) = coordinator.peers.get_mut(&peer) {
        state.delivery = Delivery::FromOutbox { next, read: None };
    }
    continue_sending(coordinator, context, peer);
}

/// Goes on with the events from the outbox, and with a result that has its place before the next
/// one. The events are read if the link has room. When there are none left, the edge gets later
/// ones as soon as they are stored.
pub(super) fn continue_sending(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let delivery = coordinator.peers.get(&peer).map(|state| &state.delivery);
    let Some(&Delivery::FromOutbox { next, read: None }) = delivery else {
        return;
    };
    results::send_held(coordinator, context, peer, next);
    let state = coordinator.peers.get_mut(&peer);
    let Some(state) = state.filter(|state| state.live.is_some()) else {
        return;
    };
    let reserved = state.outbox.reserved_next;
    if next >= reserved {
        state.delivery = Delivery::Live;
        return;
    }
    if !state.link_has_room() {
        return;
    }
    let last = next
        .saturating_add(u64::from(PAGE_ROWS))
        .min(reserved)
        .saturating_sub(1);
    let read = outbox_range(peer, state.projection_generation, next, last)
        .and_then(|(start, end)| {
            let table = TableId::EdgeOutbox;
            ReadPlan::range(table, start, end, PAGE_ROWS, PAGE_BYTES)
        })
        .and_then(|plan| context.submit_storage_read(plan));
    match read {
        Ok(read) => {
            state.delivery = Delivery::FromOutbox {
                next,
                read: Some(read),
            };
        }
        Err(_) => fail(coordinator, context, peer, Violation::Ceiling),
    }
}

/// Whether the coordinator has asked for these rows.
pub(super) fn owns_read(coordinator: &FederationCoordinator, read_id: StorageReadId) -> bool {
    let mut peers = coordinator.peers.values();
    peers.any(|state| state.delivery.awaits(read_id))
}

/// Sends the events that a read has brought, and goes on.
pub(super) fn read_completed(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    message: StorageReadCompletionMessage,
) {
    let Some((&peer, state)) = coordinator
        .peers
        .iter()
        .find(|(_, state)| state.delivery.awaits(message.read_id))
    else {
        return;
    };
    let Delivery::FromOutbox { next, .. } = state.delivery else {
        return;
    };
    let events = match message.result {
        Ok(page) => events_of(context, state, peer, next, &page.records),
        Err(_) => Err(Violation::Ceiling),
    };
    let events = match events {
        Ok(events) => events,
        Err(violation) => return fail(coordinator, context, peer, violation),
    };
    let after = next.saturating_add(u64::try_from(events.len()).unwrap_or(u64::MAX));
    for (descriptor, encoded) in events {
        results::send_held(coordinator, context, peer, descriptor.delivery_sequence);
        if !send(coordinator, context, descriptor, &encoded) {
            return;
        }
    }
    send_from(coordinator, context, peer, after);
}

/// Opens a page of rows. They are the events from `next` on, and the coordinator knows them all.
fn events_of(
    context: &StateCoreContext,
    state: &super::PeerState,
    peer: ServerId,
    next: u64,
    records: &[ReadRecord],
) -> Result<Vec<(EventDescriptor, Vec<u8>)>, Violation> {
    let mut events = Vec::new();
    for (sequence, record) in (next..).zip(records) {
        let (parts, event) = open_row(context, record).map_err(|_| Violation::Codec)?;
        let event_id = EventId::from_bytes(event.event_id);
        let bytes = u64::try_from(event.event_object.len()).unwrap_or(u64::MAX);
        if parts.target != peer
            || parts.projection_generation != state.projection_generation
            || parts.delivery_sequence != sequence
            || state.outbox.event(sequence) != Some((sequence, event_id, bytes))
        {
            return Err(Violation::Codec);
        }
        let descriptor = EventDescriptor {
            target_server_id: peer,
            delivery_sequence: sequence,
            event_id,
            object_id: FederationHash32::from_bytes(event.event_object_id),
        };
        events.push((descriptor, event.event_object));
    }
    // Only stored events are read, so there is at least one.
    if events.is_empty() {
        return Err(Violation::Codec);
    }
    Ok(events)
}

fn open_row(
    context: &StateCoreContext,
    record: &ReadRecord,
) -> Result<(OutboxKeyParts, OutboxEventRecord), RuntimeError> {
    let table = TableId::EdgeOutbox;
    let opened = context.open_storage_plaintext(table, &record.key, &record.sealed_record)?;
    let value = PersistentRecordValue::decode(table, opened.expose_for_storage_codec())?;
    decode_row(&record.key, &value)
}

/// The deletions of an edge's rows up to its event `last`.
pub(super) fn deletions(
    coordinator: &FederationCoordinator,
    peer: ServerId,
    last: Option<(u64, EventId)>,
) -> Result<Vec<RecordWrite>, RuntimeError> {
    let state = coordinator
        .peers
        .get(&peer)
        .ok_or(RuntimeError::InvalidValue)?;
    let events = state.outbox.unacked.iter().map(|(sequence, ..)| *sequence);
    events
        .take_while(|sequence| last.is_some_and(|(last, _)| *sequence <= last))
        .map(|sequence| {
            let key = outbox_key(peer, state.projection_generation, sequence)?;
            RecordWrite::delete(TableId::EdgeOutbox, key)
        })
        .collect()
}

/// Decodes the row of an event and checks that it is about the event of its key.
pub(super) fn decode_row(
    key: &StoredKey,
    value: &PersistentRecordValue,
) -> Result<(OutboxKeyParts, OutboxEventRecord), RuntimeError> {
    let parts = parse_outbox_key(key)?;
    let event = OutboxEventRecord::decode(value.body())?;
    let mut budget = DecodeBudget::new(1 << 20, 4_096);
    let object = SchemaObject::decode_exact("FederationEvent", &event.event_object, &mut budget)
        .map_err(|_| invalid_encoding())?;
    let header = EventHeader::from_object(&object).map_err(|_| invalid_encoding())?;
    if header.target_server_id != parts.target
        || header.projection_generation != parts.projection_generation
        || header.delivery_sequence != parts.delivery_sequence
        || header.event_id.as_bytes() != &event.event_id
        || federation_object_id(&event.event_object).as_bytes() != &event.event_object_id
    {
        return Err(stale_state());
    }
    Ok((parts, event))
}

fn fail(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
    violation: Violation,
) {
    let state = coordinator.peers.get(&peer);
    if let Some(live) = state.and_then(|state| state.live.as_ref()) {
        coordinator.fail_link(context, live.link, peer, violation);
    }
}

/// Tells the projector how much every edge may still get.
pub(super) fn sync_budgets(coordinator: &FederationCoordinator, context: &mut StateCoreContext) {
    for peer in coordinator.peers.keys() {
        sync_budget(coordinator, context, *peer);
    }
}

/// Tells the projector how much an edge may still get.
pub(super) fn sync_budget(
    coordinator: &FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let Some(state) = coordinator.peers.get(&peer) else {
        return;
    };
    let Ok(record) = coordinator.peer_record_at(peer, state.outbox.cursor) else {
        return;
    };
    if let Some(projector) = context.federation_mut() {
        projector.set_outbox_budget(
            peer,
            OutboxBudget {
                peer: record,
                objects: u64::try_from(state.outbox.unacked.len()).unwrap_or(u64::MAX),
                bytes: state.outbox.unacked_bytes,
                max_objects: coordinator.config.outbox_objects_per_edge,
                max_bytes: coordinator.config.outbox_bytes_per_edge,
            },
        );
    }
}

/// Ends the links of the edges for whose events the last batch had no room. It has stored instead
/// that they need a snapshot.
fn apply_fences(coordinator: &mut FederationCoordinator, context: &mut StateCoreContext) {
    let fences = context
        .federation_mut()
        .map_or_else(Vec::new, |projector| projector.take_outbox_fences());
    for peer in fences {
        if let Some(state) = coordinator.peers.get_mut(&peer) {
            state.outbox.snapshot_required = true;
            state.outbox.dirty = false;
            // One that is under way is of no use without the events that follow it.
            state.snapshot = None;
            fail(coordinator, context, peer, Violation::Ceiling);
        }
    }
}

/// Stores that an edge needs a snapshot, if the storage does not know it yet.
pub(super) fn store_requirement(
    coordinator: &mut FederationCoordinator,
    context: &mut StateCoreContext,
    peer: ServerId,
) {
    let state = coordinator.peers.get(&peer);
    if state.is_some_and(|state| state.outbox.dirty) {
        let pending = PendingCommit::OutboxRequired { peer };
        let _staged = coordinator.stage_rows(context, Vec::new(), pending, Some(peer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::MAX_FEDERATION_PEERS;

    /// An outbox with events of these sizes. The edge has stored them all.
    fn stored(sizes: &[u64]) -> OutboxState {
        let mut outbox = OutboxState::default();
        for (sequence, bytes) in (7..).zip(sizes) {
            outbox.push(sequence, EventId::from_bytes([1; 16]), *bytes);
            outbox.stored = Some(sequence);
        }
        outbox
    }

    /// The sizes of the events whose rows go with each batch.
    fn batches(outbox: &mut OutboxState) -> Vec<Vec<u64>> {
        let mut batches = Vec::new();
        while let Some(last) = outbox.deletable() {
            let events = outbox.unacked.iter();
            let events = events.take_while(|(sequence, ..)| *sequence <= last.0);
            batches.push(events.map(|(.., bytes)| *bytes).collect());
            outbox.deleted(last);
        }
        batches
    }

    #[test]
    fn a_batch_has_room_for_the_deletions_of_all_edges() {
        const LONG_MESSAGE: u64 = 5_000;
        const ROW: u64 = 256;
        let batches = batches(&mut stored(&[LONG_MESSAGE; 300]));
        assert_eq!(batches.iter().map(Vec::len).sum::<usize>(), 300);
        let largest = batches.iter().map(Vec::len).max().unwrap_or_default();
        let edges = u64::try_from(MAX_FEDERATION_PEERS * largest).unwrap_or(u64::MAX);
        assert!(edges * (LONG_MESSAGE + ROW) < 16_777_216);
    }

    #[test]
    fn an_event_goes_even_if_it_is_very_large() {
        let mut outbox = stored(&[300_000, 300, 300]);
        assert_eq!(batches(&mut outbox), [vec![300_000], vec![300, 300]]);
    }
}
