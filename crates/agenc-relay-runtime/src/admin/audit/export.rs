//! The answer to `AUDIT EXPORT`.

use std::ops::ControlFlow;

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminAuditEvent, AdminError, AuditChainCursor, AuditEvent, AuditRange,
    MAX_ADMIN_OUTPUT_LINE_BYTES, MAX_AUDIT_EVENT_BYTES, MAX_AUDIT_EXPORT_RECORDS, render_export,
};

use super::damaged;
use super::rows::StoredLog;
use super::verify::CheckpointChain;
use crate::RuntimeError;
use crate::state_core::reconstruct::RECONSTRUCTION_PAGE_ROWS;
use crate::sync::Arc;

/// Reads the records of a range.
pub(in crate::admin) struct ExportJob {
    log: Arc<StoredLog>,
    range: AuditRange,
    /// The number of the first event that is still stored.
    first_event: u64,
    /// The end of the log, without the event of this export.
    end: AuditChainCursor,
    /// No more records than this can be in the range.
    most_records: usize,
}

/// The checked records of a range.
pub(in crate::admin) struct AuditExport {
    range: AuditRange,
    checkpoints: Vec<AdminAuditCheckpoint>,
    events: Vec<AuditEvent>,
}

impl ExportJob {
    pub(super) fn new(
        log: Arc<StoredLog>,
        range: AuditRange,
        checkpoints: &CheckpointChain,
        end: AuditChainCursor,
    ) -> Result<Self, RuntimeError> {
        let first_event = checkpoints.first_event().next_sequence;
        // The event of the export itself comes last.
        let next_sequence = end.next_sequence.saturating_add(1);
        let events = next_sequence
            .min(range.to().saturating_add(1))
            .saturating_sub(first_event.max(range.from()));
        let events = usize::try_from(events)
            .ok()
            .filter(|events| *events <= MAX_AUDIT_EXPORT_RECORDS)
            .ok_or(RuntimeError::LimitExceeded)?;
        let checkpoints = if range.from() < first_event {
            usize::try_from(checkpoints.count()).unwrap_or(usize::MAX)
        } else {
            0
        };
        Ok(Self {
            log,
            range,
            first_event,
            end,
            most_records: events
                .saturating_add(checkpoints)
                .min(MAX_AUDIT_EXPORT_RECORDS),
        })
    }

    /// The most memory that the records and the lines of the answer can take together.
    pub(in crate::admin) fn memory_bytes(&self) -> u64 {
        let bytes = (self.most_records + 1) * (MAX_AUDIT_EVENT_BYTES + MAX_ADMIN_OUTPUT_LINE_BYTES);
        u64::try_from(bytes).unwrap_or(u64::MAX)
    }

    /// Reads the records and checks their signatures and their places. This blocks.
    pub(in crate::admin) fn run(self) -> Result<AuditExport, RuntimeError> {
        let range = self.range;
        // The place after the last record.
        let mut place: Option<AuditChainCursor> = None;
        let mut checkpoints = Vec::new();
        if range.from() < self.first_event {
            self.log.checkpoints(|checkpoint| {
                let tbs = checkpoint.tbs();
                if tbs.next_retained_sequence <= range.from()
                    || tbs.deleted_first_sequence > range.to()
                {
                    return Ok(());
                }
                if checkpoints.len() == MAX_AUDIT_EXPORT_RECORDS {
                    return Err(RuntimeError::LimitExceeded);
                }
                self.log.verify_checkpoint(&checkpoint)?;
                place = Some(AuditChainCursor::after_checkpoint(tbs));
                checkpoints.push(checkpoint);
                Ok(())
            })?;
        }
        let first = range.from().max(self.first_event);
        let mut events = Vec::new();
        self.log.events(first, RECONSTRUCTION_PAGE_ROWS, |event| {
            let link = event.link();
            if link.audit_sequence > range.to() {
                return Ok(ControlFlow::Break(()));
            }
            self.log.verify_event(&event)?;
            // Without a checkpoint before it, only the reader of the export knows what comes
            // before the first event.
            let before = place.unwrap_or(AuditChainCursor {
                previous_event_hash: link.previous_event_hash,
                next_sequence: first,
            });
            place = Some(before.advance(link).map_err(|_| damaged())?);
            events.push(event);
            Ok(ControlFlow::Continue(()))
        })?;
        let reaches_end = range.contains(self.end.next_sequence.saturating_sub(1));
        if reaches_end && place.is_some_and(|place| place != self.end) {
            return Err(damaged());
        }
        // The event of the export itself may still come.
        let own = usize::from(range.contains(self.end.next_sequence));
        if checkpoints.len() + events.len() + own > MAX_AUDIT_EXPORT_RECORDS {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(AuditExport {
            range,
            checkpoints,
            events,
        })
    }
}

impl AuditExport {
    /// Adds the event that this export leaves in the log if the range has it, and writes the
    /// answer.
    pub(in crate::admin) fn render(
        mut self,
        observed: AdminAuditEvent,
    ) -> Result<Vec<String>, RuntimeError> {
        let last = observed.link().audit_sequence;
        if self.range.contains(last) {
            self.events.push(AuditEvent::Admin(observed));
        }
        let next_sequence = last.saturating_add(1);
        render_export(self.range, next_sequence, &self.checkpoints, &self.events).map_err(|error| {
            match error {
                AdminError::Limit => RuntimeError::LimitExceeded,
                _ => damaged(),
            }
        })
    }
}
