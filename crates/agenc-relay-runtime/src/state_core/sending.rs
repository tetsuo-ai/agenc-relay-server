//! Lines for clients. Their memory is reserved before anything else happens.

use agenc_relay_client_wire::WireMessage;

use super::StateCoreContext;
use crate::RuntimeError;
use crate::budget::{BackingReservationPort, MemoryPermit, allocation_charge};
use crate::connection::ConnectionGeneration;
use crate::connection::sink::{QuerySnapshotPermit, QueryTotals};
use crate::state_core::fanout::{
    FanoutCommitReport, FanoutFrame, FanoutRefused, FanoutRequest, FanoutReservation, FanoutTarget,
    reserve_bounded, reserve_query,
};
use crate::sync::Arc;

/// The memory for the longest answer that a query can have. Once the answer is there, only what it
/// needs is kept.
pub(crate) struct PreparedQuerySnapshot {
    max_rows: usize,
    max_bytes: usize,
    memory: MemoryPermit,
    totals: Arc<QueryTotals>,
}

impl PreparedQuerySnapshot {
    pub(crate) fn finish(
        mut self,
        rows: usize,
        bytes: usize,
    ) -> Result<QuerySnapshotPermit, RuntimeError> {
        if rows > self.max_rows || bytes > self.max_bytes {
            return Err(RuntimeError::LimitExceeded);
        }
        let memory = self.memory.split(allocation_charge(bytes));
        let memory = memory.ok_or(RuntimeError::InvalidValue)?;
        Ok(QuerySnapshotPermit::new(rows as u64, memory, self.totals))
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

    /// For those who take memory from the budget later.
    pub(crate) fn backing_reservations(&self) -> BackingReservationPort {
        BackingReservationPort::new(Arc::clone(&self.budget))
    }

    /// Takes the memory for something of so many bytes that has to wait here.
    pub(crate) fn reserve_output_backing(
        &self,
        bytes: usize,
    ) -> Result<MemoryPermit, RuntimeError> {
        self.budget.try_acquire(allocation_charge(bytes))
    }

    /// Takes the memory for the longest answer that a query can have, if the client and all clients
    /// together may still have so many answers waiting.
    pub(crate) fn prepare_query_snapshot(
        &self,
        generation: ConnectionGeneration,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<PreparedQuerySnapshot, RuntimeError> {
        let limits = self.resource_limits;
        let session = self
            .sessions
            .query_snapshot_for(generation)
            .ok_or(RuntimeError::InvalidValue)?;
        let global = self.sessions.live_queries();
        let charge = allocation_charge(max_bytes);
        if !limits.admits_query(session, global, max_rows as u64, charge) {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(PreparedQuerySnapshot {
            max_rows,
            max_bytes,
            memory: self.budget.try_acquire(charge)?,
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
