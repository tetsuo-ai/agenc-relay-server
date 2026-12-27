//! What the coordinator tells its edges about a change.
//!
//! Every change is stored together with its events for the edges and with what each edge knows of the
//! network afterwards, whoever has asked for the change. The links send the events once they are
//! stored.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_domain::federation::{
    CoordinatorProjection, MutationContext, MutationProjection, ProjectedEvent, ProjectionRecord,
};
use agenc_relay_domain::{DomainState, MutationPlan};
use agenc_relay_federation_wire::FederationHash32;
use agenc_relay_federation_wire::{
    CanonicalEncode, EventHeader, ProjectionEntryHeader, federation_object_id,
};
use agenc_relay_storage::federation_records::{
    OUTBOX_EVENT_KIND, OutboxEventRecord, PROJECTION_ENTRY_KIND, ProjectionEntryRecord, outbox_key,
    projection_entry_key,
};
use agenc_relay_storage::{PersistentRecordValue, StoredKey, TableId};
use agenc_relay_types::{EntropySource, EventId, NetworkId, ServerId};

mod outbox;
pub(crate) use outbox::OutboxBudget;

use crate::RuntimeError;
use crate::federation::codec::events::event_arm_object;
use crate::federation::codec::projection::{projection_arm_object, projection_kind};
use crate::state_core::durable::{DurableIndex, RecordWrite};

/// An event for an edge, as it is sent.
pub struct OutboundEvent {
    /// The edge.
    pub target: ServerId,
    /// Which snapshot of the network the event follows on.
    pub projection_generation: u64,
    /// The number of the event since that snapshot.
    pub delivery_sequence: u64,
    /// The identifier of the event.
    pub event_id: EventId,
    /// The hash of `encoded`.
    pub object_id: FederationHash32,
    /// The event in the format of the links.
    pub encoded: Vec<u8>,
}

/// How far the events for an edge have come.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdgeDelivery {
    /// The last snapshot that the edge got, or gets now.
    pub projection_generation: u64,
    /// The number of the next event.
    pub next_delivery_sequence: u64,
}

/// What the edges hear of one plan, while it is being put together.
struct ProjectedOutput {
    writes: Vec<RecordWrite>,
    events: Vec<OutboundEvent>,
    /// The number of the next event of each edge.
    advances: BTreeMap<ServerId, u64>,
    revision: u64,
    state_generation: u64,
    /// The edges for which this is too much.
    fences: Vec<ServerId>,
}

/// Where an event belongs.
struct EventSlot {
    target: ServerId,
    projection_generation: u64,
    delivery_sequence: u64,
    state_generation: u64,
}

/// What the edges hear of a plan as soon as it is stored.
pub struct PendingProjection {
    fences: Vec<ServerId>,
    events: Vec<OutboundEvent>,
    projection: MutationProjection,
    advances: BTreeMap<ServerId, u64>,
}

/// What each edge knows of the network, and how far its events have come.
pub struct FederationProjector {
    network_id: NetworkId,
    index: CoordinatorProjection,
    edges: BTreeMap<ServerId, EdgeDelivery>,
    /// The edges that get no events before their next snapshot.
    snapshot_required: BTreeSet<ServerId>,
    outbox_budgets: BTreeMap<ServerId, OutboxBudget>,
    /// Those for which the last changes were too much.
    committed_fences: BTreeSet<ServerId>,
}

impl FederationProjector {
    /// The coordinator `server_id`, which knows no edges yet.
    #[must_use]
    pub fn new(network_id: NetworkId, server_id: ServerId) -> Self {
        Self {
            network_id,
            index: CoordinatorProjection::new(server_id),
            edges: BTreeMap::new(),
            snapshot_required: BTreeSet::new(),
            outbox_budgets: BTreeMap::new(),
            committed_fences: BTreeSet::new(),
        }
    }

    /// The events for an edge go on from here. After a new snapshot it can get events again.
    pub fn set_edge(&mut self, edge: ServerId, delivery: EdgeDelivery) {
        if self
            .edges
            .get(&edge)
            .is_none_or(|previous| previous.projection_generation != delivery.projection_generation)
        {
            self.snapshot_required.remove(&edge);
        }
        self.edges.insert(edge, delivery);
    }

    /// The edge gets no events before its next snapshot.
    pub(crate) fn require_snapshot(&mut self, edge: ServerId) {
        self.snapshot_required.insert(edge);
    }

    /// How far the events for an edge have come.
    #[must_use]
    pub fn edge(&self, edge: ServerId) -> Option<EdgeDelivery> {
        self.edges.get(&edge).copied()
    }

    /// What each edge knows.
    #[must_use]
    pub const fn index(&self) -> &CoordinatorProjection {
        &self.index
    }

    /// An edge knows this, as storage says at the start.
    pub fn restore_key(&mut self, edge: ServerId, record: &ProjectionRecord) {
        self.index.restore_key(edge, record);
    }

    /// An edge gets a snapshot with these entries, and knows nothing else then.
    pub fn install_edge(&mut self, edge: ServerId, records: &[ProjectionRecord]) {
        self.index.install_edge(edge, records);
    }

    /// What the edges hear of a plan, and the rows for it. `None` means that it is nothing. The limit
    /// is exceeded if an edge cannot take what the plan adds.
    pub(crate) fn project(
        &self,
        domain: &DomainState,
        plan: &MutationPlan,
        mutation: &MutationContext,
        entropy: &mut dyn EntropySource,
        row_revision: u64,
        index: &DurableIndex,
    ) -> Result<Option<(Vec<RecordWrite>, PendingProjection)>, RuntimeError> {
        let projection = self
            .index
            .derive(domain, plan, mutation)
            .map_err(|_| RuntimeError::InvalidValue)?;
        if projection.edges.is_empty() {
            return Ok(None);
        }
        let mut output = ProjectedOutput {
            writes: Vec::new(),
            events: Vec::new(),
            advances: BTreeMap::new(),
            revision: row_revision,
            state_generation: plan.resulting_revision().get(),
            fences: Vec::new(),
        };
        for delta in &projection.edges {
            let Some(delivery) = self.edges.get(&delta.target) else {
                continue;
            };
            let standing = self.index.edge(delta.target);
            if standing.is_some_and(|standing| !standing.has_room_for(delta)) {
                return Err(RuntimeError::LimitExceeded);
            }
            self.project_edge(delta, *delivery, entropy, &mut output, index)?;
        }
        Ok(Some((
            output.writes,
            PendingProjection {
                fences: output.fences,
                events: output.events,
                projection,
                advances: output.advances,
            },
        )))
    }

    fn project_edge(
        &self,
        delta: &agenc_relay_domain::federation::EdgeDelta,
        delivery: EdgeDelivery,
        entropy: &mut dyn EntropySource,
        output: &mut ProjectedOutput,
        index: &DurableIndex,
    ) -> Result<(), RuntimeError> {
        let blocked = self.snapshot_required.contains(&delta.target);
        let mut sequence = delivery.next_delivery_sequence;
        let mut reserved = Vec::new();
        for event in delta.events.iter().filter(|_| !blocked) {
            let slot = EventSlot {
                target: delta.target,
                projection_generation: delivery.projection_generation,
                delivery_sequence: sequence,
                state_generation: output.state_generation,
            };
            let outbound = self.encode_event(slot, event, entropy)?;
            reserved.push(outbound);
            sequence = sequence.checked_add(1).ok_or(RuntimeError::Overflow)?;
        }
        if !self.fit_outbox(delta.target, delivery, &reserved, output)? {
            reserved.clear();
            sequence = delivery.next_delivery_sequence;
        }
        for outbound in reserved {
            output
                .writes
                .push(outbox_write(&outbound, output.revision)?);
            output.events.push(outbound);
        }
        output.advances.insert(delta.target, sequence);
        // An edge that needs a snapshot gets its entries with it.
        for record in delta.upserts.iter().filter(|_| !blocked) {
            output.writes.push(self.entry_write(
                delta.target,
                delivery.projection_generation,
                record,
                output.revision,
            )?);
        }
        for key in &delta.removals {
            let stored = projection_entry_key(
                delta.target,
                delivery.projection_generation,
                key.kind(),
                &key.primary(),
            )?;
            // While an edge gets a snapshot, it counts as known although its rows are not all
            // stored yet.
            if !index.holds(TableId::EdgeProjection, &stored) {
                continue;
            }
            output
                .writes
                .push(RecordWrite::delete(TableId::EdgeProjection, stored)?);
        }
        Ok(())
    }

    fn encode_event(
        &self,
        slot: EventSlot,
        event: &ProjectedEvent,
        entropy: &mut dyn EntropySource,
    ) -> Result<OutboundEvent, RuntimeError> {
        let EventSlot {
            target,
            projection_generation,
            delivery_sequence: sequence,
            state_generation,
        } = slot;
        let mut id = [0_u8; 16];
        entropy
            .fill_exact(&mut id)
            .map_err(|_| RuntimeError::InvalidValue)?;
        let event_id = EventId::from_bytes(id);
        let header = EventHeader {
            network_id: self.network_id,
            target_server_id: target,
            projection_generation,
            coordinator_state_generation: state_generation,
            delivery_sequence: sequence,
            event_id,
            event_kind: event.kind(),
        };
        let arm = event_arm_object(event).map_err(|_| RuntimeError::InvalidValue)?;
        let object = header.build(&arm).map_err(|_| RuntimeError::InvalidValue)?;
        let encoded = object
            .encode_canonical()
            .map_err(|_| RuntimeError::InvalidValue)?;
        let bytes = encoded.as_slice().to_vec();
        Ok(OutboundEvent {
            target,
            projection_generation,
            delivery_sequence: sequence,
            event_id,
            object_id: federation_object_id(&bytes),
            encoded: bytes,
        })
    }

    fn entry_write(
        &self,
        target: ServerId,
        projection_generation: u64,
        record: &ProjectionRecord,
        revision: u64,
    ) -> Result<RecordWrite, RuntimeError> {
        let kind = projection_kind(record);
        let arm = projection_arm_object(record).map_err(|_| RuntimeError::InvalidValue)?;
        let entry = ProjectionEntryHeader {
            network_id: self.network_id,
            target_server_id: target,
            projection_generation,
            projection_kind: kind,
        }
        .build(&arm)
        .map_err(|_| RuntimeError::InvalidValue)?;
        let encoded = entry
            .encode_canonical()
            .map_err(|_| RuntimeError::InvalidValue)?;
        let body = ProjectionEntryRecord {
            entry_object_id: *federation_object_id(encoded.as_slice()).as_bytes(),
            entry_object: encoded.as_slice().to_vec(),
        }
        .encode()?;
        let key = record.key();
        let key = projection_entry_key(target, projection_generation, key.kind(), &key.primary())?;
        row_write(
            TableId::EdgeProjection,
            PROJECTION_ENTRY_KIND,
            key,
            revision,
            projection_generation,
            body,
        )
    }

    /// The plan is stored. Returns the events that the links can send now.
    pub fn committed(&mut self, pending: PendingProjection) -> Vec<OutboundEvent> {
        self.index.apply(&pending.projection);
        for peer in pending.fences {
            self.snapshot_required.insert(peer);
            self.committed_fences.insert(peer);
        }
        for (edge, next) in pending.advances {
            if let Some(delivery) = self.edges.get_mut(&edge) {
                delivery.next_delivery_sequence = next;
            }
        }
        pending.events
    }
}

fn outbox_write(event: &OutboundEvent, revision: u64) -> Result<RecordWrite, RuntimeError> {
    let body = OutboxEventRecord {
        event_id: *event.event_id.as_bytes(),
        event_object_id: *event.object_id.as_bytes(),
        event_object: event.encoded.clone(),
    }
    .encode()?;
    let key = outbox_key(
        event.target,
        event.projection_generation,
        event.delivery_sequence,
    )?;
    row_write(
        TableId::EdgeOutbox,
        OUTBOX_EVENT_KIND,
        key,
        revision,
        0,
        body,
    )
}

fn row_write(
    table: TableId,
    kind: u16,
    key: StoredKey,
    revision: u64,
    generation: u64,
    body: Vec<u8>,
) -> Result<RecordWrite, RuntimeError> {
    let plaintext =
        PersistentRecordValue::new(table, kind, revision, generation, None, Vec::new(), body)?
            .encode()?;
    RecordWrite::put(table, key, plaintext)
}
