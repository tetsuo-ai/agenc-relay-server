//! The audit event of a maintenance command, which runs while the relay is stopped.

use agenc_relay_admin::{
    AuditEvent, MaintenanceAuditEvent, MaintenanceAuditEventTbs, MaintenanceAuditPosition,
    MaintenanceTransition,
};
use agenc_relay_storage::{RecordMutation, TableId};

use super::AuditAuthority;
use crate::RuntimeError;
use crate::state_core::durable::{DOMAIN_RECORD_SCHEMA, audit_event_row};

impl AuditAuthority {
    /// Signs the next event of the log and makes its row. The caller stores the row together with
    /// the change that the event reports, and nothing else before it.
    pub(crate) fn maintenance_event(
        &self,
        transition: MaintenanceTransition,
        state_generation: u64,
        created_at: u64,
    ) -> Result<(MaintenanceAuditEvent, RecordMutation), RuntimeError> {
        if self.unfinished().is_some() || !self.may_sign_at(created_at) {
            return Err(RuntimeError::InvalidValue);
        }
        let end = self.events.end();
        let position = MaintenanceAuditPosition::new(
            end.next_sequence,
            created_at,
            state_generation,
            state_generation
                .checked_add(1)
                .ok_or(RuntimeError::Overflow)?,
            end.previous_event_hash,
        )
        .map_err(|_| RuntimeError::InvalidValue)?;
        let event = MaintenanceAuditEvent::sign(
            MaintenanceAuditEventTbs {
                scope: self.scope,
                audit_key_fingerprint: self.signing_key_fingerprint,
                position,
                transition,
            },
            &self.signing_key,
        )
        .map_err(|_| RuntimeError::InvalidValue)?;
        let (key, value) = audit_event_row(&AuditEvent::Maintenance(event.clone()))?;
        let row = RecordMutation::put(
            TableId::Audit,
            key,
            DOMAIN_RECORD_SCHEMA,
            None,
            value.encode()?,
        )?;
        Ok((event, row))
    }
}
