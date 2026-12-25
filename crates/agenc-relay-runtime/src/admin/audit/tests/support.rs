//! A log that a test writes by hand.
#![forbid(unsafe_code)]

use agenc_relay_admin::{
    AuditEvent, MaintenanceAuditEvent, MaintenanceAuditEventTbs, MaintenanceAuditPosition,
    MaintenanceKeyState, MaintenanceOperation, MaintenanceTransition,
};
use agenc_relay_storage::{InitialStorageRecord, PersistentRecordValue, StoredKey, TableId};
use agenc_relay_types::{DatabaseId, RecoveryEpoch, ServerIncarnation};

use super::super::*;
use crate::state_core::durable::{DOMAIN_RECORD_SCHEMA, audit_checkpoint_row, audit_event_row};
pub(super) use crate::test_support::TestResult;
use crate::test_support::audit::relay;
pub(super) use crate::test_support::audit::{
    AuditFixtureSource, audit_event_at, audit_key, signed_command,
};
use crate::test_support::{StateCoreFixture, varied_entropy};

/// The refusal of a log that breaks its rules.
pub(super) const DAMAGED: Option<RuntimeError> = Some(damaged());
/// The last second for which the audit key counts, plus one.
pub(super) const KEY_END: u64 = 1_000_000_000;

/// Writes a log by hand. Every event follows on the one before it, whatever it says.
pub(super) struct Scribe {
    pub(super) key: SigningKey,
    /// The second that the next event names.
    pub(super) second: u64,
    pub(super) events: Vec<AuditEvent>,
    pub(super) checkpoints: Vec<AdminAuditCheckpoint>,
    pub(super) place: AuditChainCursor,
    /// All events of a command name the same signature.
    command: Option<SignedCommand>,
}

impl Scribe {
    pub(super) fn new() -> Self {
        Self {
            key: audit_key(),
            second: 100,
            events: Vec::new(),
            checkpoints: Vec::new(),
            place: AuditChainCursor::genesis(),
            command: None,
        }
    }

    /// Adds one event for each of these phases of a command. If the event before them tells of the
    /// same command, it is still that one.
    pub(super) fn tell(&mut self, command: &str, phases: &[AdminAuditPhase]) -> TestResult {
        let last = self.command.take();
        let command = match last.filter(|last| last.tbs.command == command) {
            Some(last) => last,
            None => signed_command(command)?,
        };
        self.command = Some(command.clone());
        for phase in phases {
            let event = audit_event_at(&self.key, self.place, *phase, &command, self.second)?;
            self.add(AuditEvent::Admin(event))?;
        }
        Ok(())
    }

    /// Adds the event of a step of the stopped relay.
    pub(super) fn maintain(&mut self, step: usize) -> TestResult {
        let event = maintenance_event_at(self.place, step, self.second)?;
        self.add(event)
    }

    pub(super) fn add(&mut self, event: AuditEvent) -> TestResult {
        self.place = self.place.advance(event.link())?;
        self.events.push(event);
        Ok(())
    }

    /// Puts a checkpoint in the place of the oldest events, up to this number.
    pub(super) fn cut(&mut self, next_retained: u64) -> TestResult {
        let old = |event: &AuditEvent| event.link().audit_sequence < next_retained;
        let count = self.events.iter().take_while(|event| old(event)).count();
        let deleted: Vec<_> = self.events.drain(..count).collect();
        let first = deleted.first().ok_or("nothing to delete")?.link();
        let last = deleted.last().ok_or("nothing to delete")?.link();
        let previous = self.checkpoints.last();
        let tbs = AdminAuditCheckpointTbs {
            relay: relay(),
            audit_key_fingerprint: self.key.public_key().fingerprint(),
            checkpoint_sequence: u64::try_from(self.checkpoints.len())?,
            created_at: self.second,
            deleted_first_sequence: first.audit_sequence,
            deleted_last_sequence: last.audit_sequence,
            deleted_count: u64::try_from(count)?,
            deleted_last_event_hash: last.event_hash,
            next_retained_sequence: next_retained,
            previous_checkpoint_hash: previous.map_or([0; 32], AdminAuditCheckpoint::hash),
        };
        self.checkpoints
            .push(AdminAuditCheckpoint::sign(tbs, &self.key)?);
        Ok(())
    }

    pub(super) fn rows(&self) -> TestResult<Vec<InitialStorageRecord>> {
        let events = self.events.iter().map(event_row);
        let checkpoints = self.checkpoints.iter().map(checkpoint_row);
        events.chain(checkpoints).collect()
    }

    /// Reads the log as a start does.
    pub(super) fn read(&self) -> TestResult<Log> {
        Log::with_rows(self.rows()?)
    }
}

pub(super) fn event_row(event: &AuditEvent) -> TestResult<InitialStorageRecord> {
    let (key, value) = audit_event_row(event)?;
    row(TableId::Audit, key, &value)
}

pub(super) fn checkpoint_row(
    checkpoint: &AdminAuditCheckpoint,
) -> TestResult<InitialStorageRecord> {
    let (key, value) = audit_checkpoint_row(checkpoint)?;
    row(TableId::AuditCheckpoint, key, &value)
}

pub(super) fn row(
    table: TableId,
    key: StoredKey,
    value: &PersistentRecordValue,
) -> TestResult<InitialStorageRecord> {
    let value = value.encode()?;
    Ok(InitialStorageRecord::new(
        table,
        key,
        DOMAIN_RECORD_SCHEMA,
        value,
    )?)
}

/// The same event with a signature that nobody made.
pub(super) fn forged(event: &AuditEvent) -> TestResult<AuditEvent> {
    let mut bytes = event.encode();
    *bytes.last_mut().ok_or("no signature")? ^= 1;
    Ok(AuditEvent::decode_exact(&bytes)?)
}

/// A stored log, and what a start makes of it.
pub(super) struct Log {
    /// Holds the storage.
    fixture: StateCoreFixture,
    pub(super) authority: Result<AuditAuthority, RuntimeError>,
}

impl Log {
    pub(super) fn with_rows(rows: Vec<InitialStorageRecord>) -> TestResult<Self> {
        let fixture = StateCoreFixture::with_records(varied_entropy(), rows)?;
        let AuditFixtureSource {
            scope,
            keys,
            storage,
        } = fixture.audit_source()?;
        let trusted = [trusted(&audit_key())];
        Ok(Self {
            authority: AuditAuthority::reconstruct(scope, audit_key(), &trusted, storage, keys),
            fixture,
        })
    }

    /// Why the log is refused, if it is.
    pub(super) fn refusal(self) -> Option<RuntimeError> {
        self.authority.err()
    }

    /// The stored log without the checks of a start.
    pub(super) fn unchecked(&self) -> TestResult<Arc<StoredLog>> {
        let source = self.fixture.audit_source()?;
        let trusted = TrustedKeys::new(&[trusted(&audit_key())]);
        let log = StoredLog::new(relay(), trusted, source.storage, source.keys);
        Ok(Arc::new(log))
    }
}

/// The key counts from second 50 on.
pub(super) fn trusted(key: &SigningKey) -> TrustedKey {
    TrustedKey {
        public_key: key.public_key(),
        not_before: 50,
        not_after: KEY_END,
    }
}

/// The two steps with which the login index gets a new key.
pub(super) fn rotation() -> TestResult<[MaintenanceTransition; 2]> {
    let before = MaintenanceKeyState::new(1, [1; 32], 0, [0; 32], 0)?;
    let between = MaintenanceKeyState::new(2, [2; 32], 1, [1; 32], 0)?;
    let after = MaintenanceKeyState::new(2, [2; 32], 0, [0; 32], 0)?;
    Ok([
        MaintenanceTransition::new(MaintenanceOperation::LoginIndexRotateStart, before, between)?,
        MaintenanceTransition::new(MaintenanceOperation::LoginIndexRotateFinish, between, after)?,
    ])
}

/// The event at a place of a log for a step of the stopped relay.
pub(super) fn maintenance_event_at(
    place: AuditChainCursor,
    step: usize,
    second: u64,
) -> TestResult<AuditEvent> {
    let key = audit_key();
    let (number, before) = (place.next_sequence, place.previous_event_hash);
    let tbs = MaintenanceAuditEventTbs {
        scope: MaintenanceAuditScope {
            relay: relay(),
            database_instance_id: DatabaseId::from_bytes([38; 16]),
            server_incarnation: ServerIncarnation::from_bytes([33; 16]),
            recovery_epoch: RecoveryEpoch::from_bytes([34; 16]),
        },
        audit_key_fingerprint: key.public_key().fingerprint(),
        position: MaintenanceAuditPosition::new(number, second, 7, 8, before)?,
        transition: rotation()?[step],
    };
    Ok(AuditEvent::Maintenance(MaintenanceAuditEvent::sign(
        tbs, &key,
    )?))
}
