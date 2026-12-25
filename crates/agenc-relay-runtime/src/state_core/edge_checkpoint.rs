//! Exclusive ordinary-edge checkpoints with exact prepublication admission.

use super::StateCoreContext;
use super::durable::{RecordWrite, preflight_checkpoint};
use super::fanout::{FanoutRefused, FanoutRequest};
use super::pending::{PendingBatch, StagedPlan};
use crate::RuntimeError;
use agenc_relay_storage::{StorageError, TableId};

/// Only resource failures from this exact preparation may shrink a prefix.
#[derive(Debug)]
pub(crate) enum CheckpointRefused {
    Resource,
    Busy,
    Invalid,
}

impl StateCoreContext {
    /// Owns the final rows behind one exclusive checkpoint. The plan has no
    /// domain events or entity writes, so history adds nothing; a coordinator
    /// projector is explicitly refused. Submission reprojects this exact row
    /// set.
    pub(crate) fn stage_edge_checkpoint(
        &mut self,
        revision: u64,
        request: FanoutRequest,
        writes: Vec<RecordWrite>,
    ) -> Result<(), CheckpointRefused> {
        if self.is_storing() || self.quiescing {
            return Err(CheckpointRefused::Busy);
        }
        if self.federation.is_some() || !edge_rows(&writes) {
            return Err(CheckpointRefused::Invalid);
        }
        let plan = self
            .domain
            .plan_account_service_checkpoint()
            .map_err(|_| CheckpointRefused::Invalid)?;
        if plan.resulting_revision().get() != revision {
            return Err(CheckpointRefused::Invalid);
        }
        preflight_checkpoint(
            &writes,
            revision,
            &self.index,
            &self.keys,
            self.head,
            self.ceilings,
        )
        .map_err(preflight_refusal)?;
        let reservation = self.reserve_fanout(&request).map_err(fanout_refusal)?;
        if reservation.slow_consumer_count() != 0 {
            return Err(CheckpointRefused::Resource);
        }
        let staged = StagedPlan::with_record_writes(plan, reservation, None, writes);
        self.pending = Some(PendingBatch::new(staged));
        Ok(())
    }
}

fn edge_rows(writes: &[RecordWrite]) -> bool {
    !writes.is_empty()
        && writes.iter().all(|write| {
            let table = match write {
                RecordWrite::Put { table, .. } | RecordWrite::Delete { table, .. } => *table,
            };
            matches!(table, TableId::EdgeProjection | TableId::FederationPeer)
        })
}

fn preflight_refusal(error: RuntimeError) -> CheckpointRefused {
    match error {
        RuntimeError::Storage(StorageError::LimitExceeded) | RuntimeError::MemoryExhausted => {
            CheckpointRefused::Resource
        }
        _ => CheckpointRefused::Invalid,
    }
}

fn fanout_refusal(error: FanoutRefused) -> CheckpointRefused {
    match error {
        FanoutRefused::MemoryExhausted
        | FanoutRefused::Prepare(crate::connection::sink::QueueAllocationError::AllocationFailed)
        | FanoutRefused::Invalid(RuntimeError::MemoryExhausted | RuntimeError::LimitExceeded) => {
            CheckpointRefused::Resource
        }
        _ => CheckpointRefused::Invalid,
    }
}
