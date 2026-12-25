//! The signed log of what operators did.
//!
//! Every command except `PING` leaves an event in the log, and so does maintenance of the stopped
//! relay. The events form one chain: each of them names the hash of the event before it. A signed
//! checkpoint takes the place of the oldest events and says where the rest of the chain begins.
//!
//! [`AuditAuthority`] knows the end of the log and signs what comes next. It reads and checks the
//! whole log when the relay starts, so a relay never continues a log that somebody has changed.

mod export;
mod maintenance;
mod retention;
mod rows;
mod verify;

use std::ops::ControlFlow;

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminAuditCheckpointTbs, AdminAuditEvent, AdminAuditEventTbs,
    AdminAuditPhase, AuditChainCursor, AuditRange, MaintenanceAuditScope, RelayIdentity,
    SignedCommand,
};
use agenc_relay_config::TrustedKey;
use agenc_relay_crypto::SigningKey;
use agenc_relay_storage::{InspectedStorage, StorageError, StoragePort};

use crate::RuntimeError;
use crate::state_core::durable::{KeyDeriver, MAX_AUDIT_RETENTION_EVENTS};
use crate::state_core::reconstruct::{RECONSTRUCTION_PAGE_ROWS, RowSource};
use crate::sync::Arc;

pub(super) use export::ExportJob;
pub(super) use retention::RetentionJob;
use rows::StoredLog;
use verify::{CheckpointChain, EventChain, TrustedKeys};
pub(super) use verify::{Recording, is_full};

/// Checks the whole log in the database of a stopped relay, as its next start does.
pub(crate) fn check_stored_log(
    relay: RelayIdentity,
    trusted: &[TrustedKey],
    storage: InspectedStorage,
    keys: KeyDeriver,
) -> Result<(), RuntimeError> {
    let log = StoredLog::new(relay, TrustedKeys::new(trusted), storage, keys);
    verify_log(&log).map(|_ends| ())
}

/// Reads and checks the whole log, and returns the ends of its two chains.
fn verify_log(
    log: &StoredLog<impl RowSource>,
) -> Result<(CheckpointChain, EventChain), RuntimeError> {
    let mut checkpoints = CheckpointChain::default();
    log.checkpoints(|checkpoint| {
        log.verify_checkpoint(&checkpoint)?;
        checkpoints = checkpoints.after(&checkpoint)?;
        Ok(())
    })?;
    let mut events = EventChain::new(checkpoints.first_event());
    // An event that a checkpoint stands for may not be there any more.
    log.events(0, RECONSTRUCTION_PAGE_ROWS, |event| {
        log.verify_event(&event)?;
        events = events.after(&event)?;
        Ok(ControlFlow::Continue(()))
    })?;
    Ok((checkpoints, events))
}

/// The log breaks its own rules: somebody changed it, or a row was lost.
const fn damaged() -> RuntimeError {
    RuntimeError::Storage(StorageError::StaleState)
}

/// The end of the log and the key that signs what comes next.
///
/// A signed event or checkpoint counts only when the caller has stored it and says so with
/// [`Self::event_stored`] or [`Self::checkpoint_stored`].
pub(crate) struct AuditAuthority {
    scope: MaintenanceAuditScope,
    signing_key: SigningKey,
    signing_key_fingerprint: [u8; 32],
    events: EventChain,
    checkpoints: CheckpointChain,
    log: Arc<StoredLog>,
}

impl AuditAuthority {
    /// Reads and checks the whole log. This blocks: a thousand events take a tenth of a second.
    pub(crate) fn reconstruct(
        scope: MaintenanceAuditScope,
        signing_key: SigningKey,
        trusted: &[TrustedKey],
        storage: StoragePort,
        keys: KeyDeriver,
    ) -> Result<Self, RuntimeError> {
        let log = StoredLog::new(scope.relay, TrustedKeys::new(trusted), storage, keys);
        let (checkpoints, events) = verify_log(&log)?;
        Ok(Self {
            scope,
            signing_key_fingerprint: signing_key.public_key().fingerprint(),
            signing_key,
            events,
            checkpoints,
            log: Arc::new(log),
        })
    }

    /// Whether the relay itself accepts what its key signs at this second.
    pub(crate) fn may_sign_at(&self, second: u64) -> bool {
        self.log.trusts(&self.signing_key_fingerprint, second)
    }

    /// The event that announced an action whose outcome is not in the log. Nothing else can be
    /// added before the outcome.
    pub(crate) const fn unfinished(&self) -> Option<&AdminAuditEvent> {
        self.events.intent()
    }

    /// Signs the next event.
    pub(crate) fn sign(
        &self,
        command: &SignedCommand,
        phase: AdminAuditPhase,
        created_at: u64,
    ) -> Result<AdminAuditEvent, RuntimeError> {
        if !self.may_sign_at(created_at) {
            return Err(RuntimeError::InvalidValue);
        }
        let end = self.events.end();
        let tbs = AdminAuditEventTbs {
            audit_key_fingerprint: self.signing_key_fingerprint,
            audit_sequence: end.next_sequence,
            created_at,
            phase,
            previous_event_hash: end.previous_event_hash,
            command: command.clone(),
        };
        let event = AdminAuditEvent::sign(tbs, &self.signing_key)
            .map_err(|_| RuntimeError::InvalidValue)?;
        // What the next start would refuse is not written.
        self.events.after_admin(&event)?;
        Ok(event)
    }

    /// The event is stored: it is the end of the log now.
    pub(crate) fn event_stored(&mut self, event: &AdminAuditEvent) -> Result<(), RuntimeError> {
        self.events = self.events.after_admin(event)?;
        Ok(())
    }

    /// The job that reads a range for `AUDIT EXPORT`. [`RuntimeError::LimitExceeded`] if the range
    /// is too long for one answer.
    pub(super) fn export(&self, range: AuditRange) -> Result<ExportJob, RuntimeError> {
        ExportJob::new(
            Arc::clone(&self.log),
            range,
            &self.checkpoints,
            self.events.end(),
        )
    }

    /// The job that finds the events which are older than this many seconds.
    ///
    /// There is none while the clock runs behind the log, while the key may not sign, and for a
    /// day after a checkpoint, because checkpoints are never deleted.
    pub(super) fn retention(&self, now: u64, keep_seconds: u64) -> Option<RetentionJob> {
        let due = self.unfinished().is_none()
            && self.may_sign_at(now)
            && now >= self.events.latest()
            && self.checkpoints.next_is_due(now);
        due.then(|| now.checked_sub(keep_seconds))
            .flatten()
            .map(|cutoff| {
                RetentionJob::new(
                    Arc::clone(&self.log),
                    self.checkpoints.first_event(),
                    cutoff,
                    MAX_AUDIT_RETENTION_EVENTS,
                )
            })
    }

    /// Signs the checkpoint that takes the place of the events before `end`.
    pub(super) fn sign_checkpoint(
        &self,
        end: AuditChainCursor,
        created_at: u64,
    ) -> Result<AdminAuditCheckpoint, RuntimeError> {
        let first = self.checkpoints.first_event().next_sequence;
        if end.next_sequence > self.events.end().next_sequence {
            return Err(damaged());
        }
        let tbs = AdminAuditCheckpointTbs {
            relay: self.scope.relay,
            audit_key_fingerprint: self.signing_key_fingerprint,
            checkpoint_sequence: self.checkpoints.count(),
            created_at,
            deleted_first_sequence: first,
            deleted_last_sequence: end.next_sequence.saturating_sub(1),
            deleted_count: end.next_sequence.saturating_sub(first),
            deleted_last_event_hash: end.previous_event_hash,
            next_retained_sequence: end.next_sequence,
            previous_checkpoint_hash: self.checkpoints.newest_hash(),
        };
        AdminAuditCheckpoint::sign(tbs, &self.signing_key).map_err(|_| RuntimeError::InvalidValue)
    }

    /// The checkpoint is stored, and the events that it stands for are gone.
    pub(super) fn checkpoint_stored(
        &mut self,
        checkpoint: &AdminAuditCheckpoint,
    ) -> Result<(), RuntimeError> {
        self.checkpoints = self.checkpoints.after(checkpoint)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
