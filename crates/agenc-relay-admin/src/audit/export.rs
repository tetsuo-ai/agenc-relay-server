//! The answer to `AUDIT EXPORT`.

use super::{AdminAuditCheckpoint, AuditEvent};
use crate::answer::{AdminReply, render_checkpoint, render_event};
use crate::{AdminError, AuditRange};

/// Most checkpoints and events in one export. An operator asks for a longer range in parts.
pub const MAX_AUDIT_EXPORT_RECORDS: usize = 6_000;

/// Writes the answer to `AUDIT EXPORT`: the checkpoints, the events and the final line.
///
/// `next_sequence` is the number that the next event of the log will get. The records have to
/// cover the range up to there without a gap: checkpoints in order for the deleted part, then
/// every event. The caller has verified the records.
///
/// More than [`MAX_AUDIT_EXPORT_RECORDS`] records are refused with [`AdminError::Limit`].
pub fn render_export(
    range: AuditRange,
    next_sequence: u64,
    checkpoints: &[AdminAuditCheckpoint],
    events: &[AuditEvent],
) -> Result<Vec<String>, AdminError> {
    if checkpoints.len().saturating_add(events.len()) > MAX_AUDIT_EXPORT_RECORDS {
        return Err(AdminError::Limit);
    }
    let end = range
        .to()
        .saturating_add(1)
        .min(next_sequence)
        .max(range.from());
    let mut covered = range.from();
    let mut lines = Vec::with_capacity(checkpoints.len() + events.len() + 1);
    for checkpoint in checkpoints {
        let tbs = checkpoint.tbs();
        if tbs.deleted_first_sequence.max(range.from()) != covered
            || tbs.next_retained_sequence <= covered
            || covered >= end
        {
            return Err(AdminError::Audit);
        }
        covered = tbs.next_retained_sequence.min(end);
        lines.push(render_checkpoint(checkpoint));
    }
    for event in events {
        if event.link().audit_sequence != covered || covered >= end {
            return Err(AdminError::Audit);
        }
        covered += 1;
        lines.push(render_event(event));
    }
    if covered != end {
        return Err(AdminError::Audit);
    }
    let summary = format!("{} checkpoints, {} events", checkpoints.len(), events.len());
    lines.push(AdminReply::Done(summary).render("AUDIT"));
    Ok(lines)
}
