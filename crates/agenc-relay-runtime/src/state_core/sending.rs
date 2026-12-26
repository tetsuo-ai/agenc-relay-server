//! Lines for clients. Their memory is reserved before anything else happens.

use agenc_relay_client_wire::WireMessage;

use super::StateCoreContext;
use crate::RuntimeError;
use crate::budget::{BoundedMemoryCharges, MemoryBudgetPort as _, MemoryCharge, MemoryPermitBatch};
use crate::connection::ConnectionGeneration;
use crate::connection::sink::{QuerySnapshotPermit, QueryTotals};
use crate::state_core::fanout::{
    FanoutCommitReport, FanoutFrame, FanoutRefused, FanoutRequest, FanoutReservation, FanoutTarget,
    reserve_bounded, reserve_query,
};
use crate::sync::Arc;

/// A side-effect-free query allocation reservation sealed only after the
/// immutable projection reports its exact row count and requested backing.
pub(crate) struct PreparedQuerySnapshot {
    max_rows: u64,
    max_backing_capacity: u64,
    permits: MemoryPermitBatch,
    totals: Arc<QueryTotals>,
}

impl PreparedQuerySnapshot {
    pub(crate) fn finish(
        mut self,
        rows: usize,
        backing_capacity: usize,
    ) -> Result<QuerySnapshotPermit, RuntimeError> {
        let rows = u64::try_from(rows).map_err(|_| RuntimeError::Overflow)?;
        let backing_capacity =
            u64::try_from(backing_capacity).map_err(|_| RuntimeError::Overflow)?;
        if rows > self.max_rows || backing_capacity > self.max_backing_capacity {
            return Err(RuntimeError::LimitExceeded);
        }
        let charge = MemoryCharge::allocation(backing_capacity)?;
        let permit = self
            .permits
            .split_exact(charge.bytes())
            .ok_or(RuntimeError::InvalidValue)?;
        Ok(QuerySnapshotPermit::new(rows, permit, self.totals))
    }
}

impl StateCoreContext {
    /// Delivers frames to one connection immediately (replies, notices).
    /// Nobody reads what is said to a client that has left.
    pub fn send_to(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<FanoutCommitReport, FanoutRefused> {
        if self.sessions.has_left(generation) {
            return Ok(FanoutCommitReport::retained());
        }
        // A connection owing a floored response sees everything the server
        // told it afterwards in that order, not before it.
        let frames = match self.queue_behind_secret_floor(generation, frames) {
            Ok(report) => return Ok(report),
            Err(frames) => frames,
        };
        let request = self.fanout_request_to(generation, frames)?;
        self.fanout_now(request)
    }

    /// Hands an owner only the ability to reserve backing from the existing budget.
    pub(crate) fn backing_reservations(&self) -> crate::budget::BackingReservationPort {
        crate::budget::BackingReservationPort::new(Arc::clone(&self.budget))
    }

    /// Charges bounded output retained before it can enter a client queue.
    pub(crate) fn reserve_output_backing(
        &self,
        capacity: usize,
    ) -> Result<crate::budget::MemoryPermit, RuntimeError> {
        let charge =
            MemoryCharge::allocation(u64::try_from(capacity).map_err(|_| RuntimeError::Overflow)?)?;
        self.budget
            .try_acquire_batch(BoundedMemoryCharges::new(&[charge])?)?
            .split_exact(charge.bytes())
            .ok_or(RuntimeError::InvalidValue)
    }

    /// Reserves all live query ceilings and the maximum backing charge before
    /// the caller allocates its immutable projection.
    pub(crate) fn prepare_query_snapshot(
        &self,
        generation: ConnectionGeneration,
        max_rows: usize,
        max_backing_capacity: usize,
    ) -> Result<PreparedQuerySnapshot, RuntimeError> {
        let max_rows = u64::try_from(max_rows).map_err(|_| RuntimeError::Overflow)?;
        let max_backing_capacity =
            u64::try_from(max_backing_capacity).map_err(|_| RuntimeError::Overflow)?;
        let limits = self.resource_limits;
        let session = self
            .sessions
            .query_snapshot_for(generation)
            .ok_or(RuntimeError::InvalidValue)?;
        let global = self.sessions.live_queries();
        let charge = MemoryCharge::allocation(max_backing_capacity)?;
        if !limits.admits_query(session, global, max_rows, charge.bytes()) {
            return Err(RuntimeError::LimitExceeded);
        }
        let permits = self
            .budget
            .try_acquire_batch(BoundedMemoryCharges::new(&[charge])?)?;
        Ok(PreparedQuerySnapshot {
            max_rows,
            max_backing_capacity,
            permits,
            totals: self.sessions.query_totals(),
        })
    }

    /// The configured ceiling of one response batch, which one logical reply
    /// sent through the fanout may not exceed.
    pub(crate) const fn response_batch_bytes(&self) -> usize {
        self.resource_limits.response_batch_bytes()
    }

    /// Sends one page of a coordinator's reply. The coordinator filled it under
    /// its own name and without tags, so here it can be longer than one
    /// response batch and is then sent in several.
    pub(crate) fn send_page_to(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<(), FanoutRefused> {
        let mut part = Vec::new();
        let mut part_bytes = 0_usize;
        for frame in frames {
            let bytes = frame.measure()?.bytes();
            if !part.is_empty() && part_bytes.saturating_add(bytes) > self.response_batch_bytes() {
                self.send_to(generation, core::mem::take(&mut part))?;
                part_bytes = 0;
            }
            part_bytes = part_bytes.saturating_add(bytes);
            part.push(frame);
        }
        if !part.is_empty() {
            self.send_to(generation, part)?;
        }
        Ok(())
    }

    /// Sends a query response through the existing fanout path while moving
    /// its snapshot lease into the final queued frame.
    pub(crate) fn send_query_to(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
        snapshot: QuerySnapshotPermit,
    ) -> Result<FanoutCommitReport, FanoutRefused> {
        let request = self.fanout_request_to(generation, frames)?;
        let reservation = self.reserve_query_fanout(&request, snapshot)?;
        Ok(self.commit_fanout(reservation))
    }

    /// Builds one generation-fenced fanout without making its frames visible.
    pub(crate) fn fanout_request_to(
        &self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
    ) -> Result<FanoutRequest, FanoutRefused> {
        let sink = self
            .sessions
            .sink_for_generation(generation)
            .ok_or(FanoutRefused::Invalid(RuntimeError::InvalidValue))?;
        let mut fanout_frames = Vec::new();
        fanout_frames
            .try_reserve_exact(frames.len())
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        for frame in frames {
            fanout_frames.push(FanoutFrame::new(frame, vec![0])?);
        }
        Ok(FanoutRequest::new(
            vec![FanoutTarget { generation, sink }],
            fanout_frames,
        )?)
    }

    /// Reserves and commits a fanout with no plan behind it.
    pub fn fanout_now(
        &mut self,
        request: FanoutRequest,
    ) -> Result<FanoutCommitReport, FanoutRefused> {
        let reservation = self.reserve_fanout(&request)?;
        Ok(self.commit_fanout(reservation))
    }

    pub(super) fn reserve_fanout(
        &self,
        request: &FanoutRequest,
    ) -> Result<FanoutReservation, FanoutRefused> {
        reserve_bounded(
            request,
            self.budget.as_ref(),
            self.resource_limits.response_batch_bytes(),
        )
    }

    pub(crate) fn reserve_query_fanout(
        &self,
        request: &FanoutRequest,
        snapshot: QuerySnapshotPermit,
    ) -> Result<FanoutReservation, FanoutRefused> {
        reserve_query(
            request,
            self.budget.as_ref(),
            self.resource_limits.response_batch_bytes(),
            snapshot,
        )
    }

    pub(crate) fn commit_fanout(&mut self, reservation: FanoutReservation) -> FanoutCommitReport {
        let report = reservation.commit();
        for generation in report.slow_consumer_generations() {
            self.sessions.mark_sink_gone(generation);
        }
        report
    }
}
