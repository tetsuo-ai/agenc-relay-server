//! Finding the events that are old enough to be replaced by a checkpoint.

use std::ops::ControlFlow;

use agenc_relay_admin::AuditChainCursor;

use super::rows::StoredLog;
use super::verify::EventChain;
use crate::RuntimeError;
use crate::sync::Arc;

/// Events in one read. Most sweeps find nothing to delete.
const PAGE_ROWS: u16 = 256;

/// Reads the oldest events.
pub(in crate::admin) struct RetentionJob {
    log: Arc<StoredLog>,
    /// The place of the first event that is still stored.
    start: AuditChainCursor,
    /// Events from before this second may go.
    cutoff: u64,
    /// How many events a checkpoint can stand for.
    most_events: usize,
}

impl RetentionJob {
    pub(super) const fn new(
        log: Arc<StoredLog>,
        start: AuditChainCursor,
        cutoff: u64,
        most_events: usize,
    ) -> Self {
        Self {
            log,
            start,
            cutoff,
            most_events,
        }
    }

    /// Checks the oldest events once more and returns the place after the last one that may go, if
    /// there is one. This blocks.
    ///
    /// It stops at the first event that is young enough, even if older ones follow because
    /// somebody has set the clock, and it never separates an action from its outcome.
    pub(in crate::admin) fn run(self) -> Result<Option<AuditChainCursor>, RuntimeError> {
        let mut chain = EventChain::new(self.start);
        let mut examined = 0;
        let mut end = None;
        let first = self.start.next_sequence;
        self.log.events(first, PAGE_ROWS, |event| {
            if event.created_at() >= self.cutoff || examined == self.most_events {
                return Ok(ControlFlow::Break(()));
            }
            self.log.verify_event(&event)?;
            chain = chain.after(&event)?;
            examined += 1;
            if chain.intent().is_none() {
                end = Some(chain.end());
            }
            Ok(ControlFlow::Continue(()))
        })?;
        Ok(end)
    }
}
