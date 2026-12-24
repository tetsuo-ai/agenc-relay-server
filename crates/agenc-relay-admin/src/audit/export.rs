//! Export framing for the audit chain: checkpoints, then every event in sequence order.
#![forbid(unsafe_code)]

use super::*;
use crate::AuditEvent;

fn render_event(batch_id: &str, event: &AuditEvent) -> Result<String, AdminError> {
    let token = encode_base64url(&event.encode()?);
    Ok(match event {
        AuditEvent::Admin(_) => format!("@batch={batch_id} NOTE AUDIT EVENT {token} :Audit event"),
        AuditEvent::Maintenance(_) => {
            format!("@batch={batch_id} NOTE AUDIT MAINTENANCE {token} :Maintenance audit event")
        }
    })
}

/// Renders one complete `AUDIT EXPORT` batch.
///
/// Callers verify every record first; this function checks ordering,
/// coverage against the requested range, and the record and byte ceilings,
/// and refuses to render a partial batch.
pub fn render_export_batch(
    batch_id: &[u8; 16],
    range: AuditRange,
    checkpoints: &[AdminAuditCheckpoint],
    events: &[AuditEvent],
) -> Result<Vec<String>, AdminError> {
    let records = checkpoints
        .len()
        .checked_add(events.len())
        .ok_or(AdminError::Overflow)?;
    if records > MAX_AUDIT_EXPORT_RECORDS {
        return Err(AdminError::Limit);
    }
    check_checkpoint_order(range, checkpoints)?;
    check_event_order(range, events.iter().map(AuditEvent::audit_sequence))?;
    check_export_coverage(
        range,
        checkpoints,
        events.iter().map(AuditEvent::audit_sequence),
    )?;
    let id = encode_base64url(batch_id);
    let mut lines = Vec::with_capacity(records.saturating_add(2));
    lines.push(format!(
        "BATCH +{id} agenc.ag/audit {} {} {} {}",
        range.from(),
        range.to(),
        events.len(),
        checkpoints.len()
    ));
    for checkpoint in checkpoints {
        let token = encode_base64url(&checkpoint.encode()?);
        lines.push(format!(
            "@batch={id} NOTE AUDIT CHECKPOINT {token} :Audit checkpoint"
        ));
    }
    for event in events {
        lines.push(render_event(&id, event)?);
    }
    lines.push(format!("BATCH -{id}"));
    check_export_bytes(&lines)?;
    Ok(lines)
}
