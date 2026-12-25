//! What a log has to look like.

use std::collections::BTreeMap;

use agenc_relay_admin::{
    AdminAuditCheckpoint, AdminAuditEvent, AdminAuditPhase, AdminCommand, AuditChainCursor,
    AuditEvent, MaintenanceAuditEvent,
};
use agenc_relay_config::TrustedKey;
use agenc_relay_crypto::PublicKey;

use super::damaged;
use crate::RuntimeError;
use crate::state_core::durable::MAX_AUDIT_RETENTION_EVENTS;

/// The shortest time between two checkpoints, in seconds.
const CHECKPOINT_INTERVAL: u64 = 24 * 60 * 60;

/// The keys that may have signed the log, by their fingerprints.
pub(super) struct TrustedKeys(BTreeMap<[u8; 32], TrustedKey>);

impl TrustedKeys {
    pub(super) fn new(keys: &[TrustedKey]) -> Self {
        let by_fingerprint = |key: &TrustedKey| (key.public_key.fingerprint(), key.clone());
        Self(keys.iter().map(by_fingerprint).collect())
    }

    /// The key with this fingerprint, if it counted at this second.
    pub(super) fn get(&self, fingerprint: &[u8; 32], second: u64) -> Option<&PublicKey> {
        self.0
            .get(fingerprint)
            .filter(|key| (key.not_before..key.not_after).contains(&second))
            .map(|key| &key.public_key)
    }
}

/// How the log tells of a command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::admin) enum Recording {
    /// Not at all.
    Nothing,
    /// One event says that the operator read something.
    Observation,
    /// One event is stored together with the change of the database.
    Mutation,
    /// One event announces an action outside the database, and the next one says how it went.
    Action,
    /// One event announces that the relay stops.
    Ending,
}

impl Recording {
    pub(in crate::admin) const fn of(command: &AdminCommand) -> Self {
        match command {
            AdminCommand::Ping => Self::Nothing,
            AdminCommand::Motd
            | AdminCommand::Version
            | AdminCommand::Time
            | AdminCommand::Info
            | AdminCommand::Links
            | AdminCommand::Stats(_)
            | AdminCommand::Show(_)
            | AdminCommand::AuditExport(_) => Self::Observation,
            AdminCommand::AccountSuspend { .. }
            | AdminCommand::AccountRestore { .. }
            | AdminCommand::ChannelQuarantine { .. }
            | AdminCommand::ChannelHistoryPurge { .. }
            | AdminCommand::ChannelClose { .. } => Self::Mutation,
            AdminCommand::Rehash(_)
            | AdminCommand::Kill { .. }
            | AdminCommand::Connect { .. }
            | AdminCommand::Squit { .. }
            | AdminCommand::PeerQuarantine { .. }
            | AdminCommand::PeerRestore { .. }
            | AdminCommand::BackupCreate(_) => Self::Action,
            AdminCommand::Restart(_) | AdminCommand::Die(_) => Self::Ending,
        }
    }

    /// The phase of the command's first event.
    const fn first_phase(self) -> Option<AdminAuditPhase> {
        match self {
            Self::Nothing => None,
            Self::Observation => Some(AdminAuditPhase::Observed),
            Self::Mutation => Some(AdminAuditPhase::CommittedMutation),
            Self::Action | Self::Ending => Some(AdminAuditPhase::Intent),
        }
    }
}

/// The end of a chain of events, and what may follow.
pub(super) struct EventChain {
    end: AuditChainCursor,
    /// The latest second that an event names.
    latest: u64,
    /// The event that announced an action. How it went has to come next.
    intent: Option<AdminAuditEvent>,
}

impl EventChain {
    /// A chain whose next event has this place.
    pub(super) const fn new(end: AuditChainCursor) -> Self {
        Self {
            end,
            latest: 0,
            intent: None,
        }
    }

    pub(super) const fn end(&self) -> AuditChainCursor {
        self.end
    }

    pub(super) const fn latest(&self) -> u64 {
        self.latest
    }

    pub(super) const fn intent(&self) -> Option<&AdminAuditEvent> {
        self.intent.as_ref()
    }

    /// The chain with one more event, if the event may follow.
    pub(super) fn after(&self, event: &AuditEvent) -> Result<Self, RuntimeError> {
        match event {
            AuditEvent::Admin(event) => self.after_admin(event),
            AuditEvent::Maintenance(event) => self.after_maintenance(event),
        }
    }

    pub(super) fn after_admin(&self, event: &AdminAuditEvent) -> Result<Self, RuntimeError> {
        let tbs = event.tbs();
        let command = &tbs.command.tbs.command;
        let recording = Recording::of(&AdminCommand::parse_exact(command).map_err(|_| damaged())?);
        let fits = match &self.intent {
            None => recording.first_phase() == Some(tbs.phase),
            Some(intent) => {
                intent.tbs().command == tbs.command
                    && matches!(
                        tbs.phase,
                        AdminAuditPhase::OutcomeSuccess | AdminAuditPhase::OutcomeFailure
                    )
            }
        };
        if !fits {
            return Err(damaged());
        }
        let announces = self.intent.is_none() && recording == Recording::Action;
        Ok(Self {
            end: self.end.advance(event.link()).map_err(|_| damaged())?,
            latest: self.latest.max(tbs.created_at),
            intent: announces.then(|| event.clone()),
        })
    }

    fn after_maintenance(&self, event: &MaintenanceAuditEvent) -> Result<Self, RuntimeError> {
        if self.intent.is_some() {
            return Err(damaged());
        }
        Ok(Self {
            end: self.end.advance(event.link()).map_err(|_| damaged())?,
            latest: self.latest.max(event.tbs().position.created_at()),
            intent: None,
        })
    }
}

/// The end of the chain of checkpoints. The newest one says all that the next one needs.
#[derive(Default)]
pub(super) struct CheckpointChain {
    newest: Option<AdminAuditCheckpoint>,
}

impl CheckpointChain {
    /// How many checkpoints there are.
    pub(super) fn count(&self) -> u64 {
        self.newest.as_ref().map_or(0, |newest| {
            newest.tbs().checkpoint_sequence.saturating_add(1)
        })
    }

    /// The hash that the next checkpoint names.
    pub(super) fn newest_hash(&self) -> [u8; 32] {
        self.newest
            .as_ref()
            .map_or([0; 32], AdminAuditCheckpoint::hash)
    }

    /// The place of the first event that is still stored.
    pub(super) fn first_event(&self) -> AuditChainCursor {
        self.newest
            .as_ref()
            .map_or(AuditChainCursor::genesis(), |newest| {
                AuditChainCursor::after_checkpoint(newest.tbs())
            })
    }

    /// Whether it is time for the next checkpoint. After one that could not take all old events
    /// it always is.
    pub(super) fn next_is_due(&self, now: u64) -> bool {
        self.newest.as_ref().is_none_or(|newest| {
            let tbs = newest.tbs();
            now >= tbs.created_at.saturating_add(CHECKPOINT_INTERVAL) || is_full(newest)
        })
    }

    /// The chain with one more checkpoint, if the checkpoint may follow.
    pub(super) fn after(&self, next: &AdminAuditCheckpoint) -> Result<Self, RuntimeError> {
        let tbs = next.tbs();
        let fits = tbs.checkpoint_sequence == self.count()
            && tbs.previous_checkpoint_hash == self.newest_hash()
            && tbs.deleted_first_sequence == self.first_event().next_sequence;
        fits.then(|| Self {
            newest: Some(next.clone()),
        })
        .ok_or_else(damaged)
    }
}

/// Whether a checkpoint stands for as many events as one can, so that there may be more to delete.
/// An action at the end that has its outcome behind it is left to the next one.
pub(in crate::admin) fn is_full(checkpoint: &AdminAuditCheckpoint) -> bool {
    usize::try_from(checkpoint.tbs().deleted_count)
        .is_ok_and(|deleted| deleted + 1 >= MAX_AUDIT_RETENTION_EVENTS)
}
