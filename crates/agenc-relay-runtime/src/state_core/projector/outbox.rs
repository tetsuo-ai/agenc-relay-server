//! How many events are kept for an edge that does not take them. If they become too many, it gets no
//! more, and a snapshot of the network when it is back.

#[cfg(test)]
mod tests;

use agenc_relay_storage::TableId;
use agenc_relay_storage::federation_records::{
    FederationPeerRecord, PEER_RECORD_KIND, PeerPhase, peer_key,
};
use agenc_relay_types::ServerId;

use super::{EdgeDelivery, FederationProjector, OutboundEvent, ProjectedOutput, row_write};
use crate::RuntimeError;

/// What is kept for an edge now, and how much it may be.
pub(crate) struct OutboxBudget {
    pub(crate) peer: FederationPeerRecord,
    pub(crate) objects: u64,
    pub(crate) bytes: u64,
    pub(crate) max_objects: u64,
    pub(crate) max_bytes: u64,
}

impl FederationProjector {
    pub(crate) fn set_outbox_budget(&mut self, peer: ServerId, budget: OutboxBudget) {
        self.outbox_budgets.insert(peer, budget);
    }

    /// The edges for which it has become too much since the last call.
    pub(crate) fn take_outbox_fences(&mut self) -> Vec<ServerId> {
        std::mem::take(&mut self.committed_fences)
            .into_iter()
            .collect()
    }

    /// Whether these events can be kept as well. If not, the row of the edge says from now on that it
    /// needs a snapshot.
    pub(super) fn fit_outbox(
        &self,
        peer: ServerId,
        delivery: EdgeDelivery,
        events: &[OutboundEvent],
        output: &mut ProjectedOutput,
    ) -> Result<bool, RuntimeError> {
        if events.is_empty() {
            return Ok(true);
        }
        let Some(budget) = self.outbox_budgets.get(&peer) else {
            return Ok(true);
        };
        let objects = u64::try_from(events.len()).map_err(|_| RuntimeError::Overflow)?;
        let bytes = events.iter().try_fold(0_u64, |sum, event| {
            let bytes = u64::try_from(event.encoded.len()).map_err(|_| RuntimeError::Overflow)?;
            sum.checked_add(bytes).ok_or(RuntimeError::Overflow)
        })?;
        if budget
            .objects
            .checked_add(objects)
            .is_some_and(|count| count <= budget.max_objects)
            && budget
                .bytes
                .checked_add(bytes)
                .is_some_and(|count| count <= budget.max_bytes)
        {
            return Ok(true);
        }
        let mut record = budget.peer.clone();
        record.projection_generation = delivery.projection_generation;
        record.next_delivery_sequence = delivery.next_delivery_sequence;
        record.snapshot_required = true;
        if record.phase == PeerPhase::Ready {
            record.phase = PeerPhase::Suspended;
        }
        output.writes.push(row_write(
            TableId::FederationPeer,
            PEER_RECORD_KIND,
            peer_key(peer)?,
            output.revision,
            0,
            record.encode()?,
        )?);
        output.fences.push(peer);
        Ok(false)
    }
}
