//! The audit log of the fixture's relay: its keys, its events and the storage that holds them.
#![forbid(unsafe_code)]

use agenc_relay_admin::{
    AdminAuditEvent, AdminAuditEventTbs, AdminAuditPhase, AdminCommandTbs, AdminError,
    AdminSessionId, AuditChainCursor, AuditContent as _, AuditEvent, MaintenanceAuditScope,
    RelayIdentity, SignedCommand,
};
use agenc_relay_crypto::SigningKey;
use agenc_relay_storage::StoragePort;
use agenc_relay_types::OperatorId;

use super::*;
use crate::state_core::durable::{DOMAIN_RECORD_SCHEMA, audit_event_row};

/// The fixture's relay, as the log names it.
pub(crate) const fn relay() -> RelayIdentity {
    RelayIdentity {
        network_id: FIXTURE_NETWORK,
        server_id: FIXTURE_SERVER,
    }
}

/// The key that signs the events.
pub(crate) fn audit_key() -> SigningKey {
    SigningKey::from_seed(&[22; 64])
}

/// The key of the one operator who gives commands.
pub(crate) fn operator_key() -> SigningKey {
    SigningKey::from_seed(&[21; 64])
}

/// A command as the operator signed it for the fixture's relay.
pub(crate) fn signed_command(command: &str) -> TestResult<SignedCommand> {
    let key = operator_key();
    let tbs = AdminCommandTbs {
        relay: relay(),
        session_id: AdminSessionId::from_bytes([23; 32]),
        counter: 0,
        confirmation_token_hash: None,
        command: command.to_owned(),
    };
    Ok(SignedCommand {
        operator_id: OperatorId::from_bytes([24; 16]),
        operator_key_fingerprint: key.public_key().fingerprint(),
        signature: tbs.sign(&key)?,
        tbs,
    })
}

/// The first event of a log: how far a command had got at second 50.
pub(crate) fn audit_event(phase: AdminAuditPhase, command: &str) -> TestResult<AdminAuditEvent> {
    audit_event_of(phase, &signed_command(command)?, 50)
}

/// The first event of a log: how far this command had got at a second.
pub(crate) fn audit_event_of(
    phase: AdminAuditPhase,
    command: &SignedCommand,
    created_at: u64,
) -> TestResult<AdminAuditEvent> {
    let start = AuditChainCursor::genesis();
    audit_event_at(&audit_key(), start, phase, command, created_at)
}

/// The event at a place of a log, signed with any key.
pub(crate) fn audit_event_at(
    key: &SigningKey,
    place: AuditChainCursor,
    phase: AdminAuditPhase,
    command: &SignedCommand,
    created_at: u64,
) -> TestResult<AdminAuditEvent> {
    let tbs = AdminAuditEventTbs {
        audit_key_fingerprint: key.public_key().fingerprint(),
        audit_sequence: place.next_sequence,
        created_at,
        phase,
        previous_event_hash: place.previous_event_hash,
        command: command.clone(),
    };
    Ok(AdminAuditEvent::sign(tbs, key)?)
}

/// The rows of a log in which an operator gave this question at each of these seconds.
pub(crate) fn audit_history(
    question: &str,
    seconds: impl IntoIterator<Item = u64>,
) -> TestResult<Vec<InitialStorageRecord>> {
    let command = signed_command(question)?;
    let audit_key_fingerprint = audit_key().public_key().fingerprint();
    let mut previous_event_hash = [0; 32];
    let mut contents = Vec::new();
    for (audit_sequence, created_at) in (0..).zip(seconds) {
        let tbs = AdminAuditEventTbs {
            audit_key_fingerprint,
            audit_sequence,
            created_at,
            phase: AdminAuditPhase::Observed,
            previous_event_hash,
            command: command.clone(),
        };
        previous_event_hash = *AdminAuditEventTbs::hash(&tbs.encode())?.as_bytes();
        contents.push(tbs);
    }
    let mut rows = Vec::with_capacity(contents.len());
    for event in sign_all(&contents)? {
        let (key, value) = audit_event_row(&AuditEvent::Admin(event))?;
        let value = value.encode()?;
        rows.push(InitialStorageRecord::new(
            TableId::Audit,
            key,
            DOMAIN_RECORD_SCHEMA,
            value,
        )?);
    }
    Ok(rows)
}

/// Signs the events of a log. A signature takes long, so every core signs a part of them.
fn sign_all(contents: &[AdminAuditEventTbs]) -> TestResult<Vec<AdminAuditEvent>> {
    let cores = std::thread::available_parallelism()?.get();
    let sign = |part: &[AdminAuditEventTbs]| -> Result<Vec<_>, AdminError> {
        let key = audit_key();
        let events = part
            .iter()
            .map(|tbs| AdminAuditEvent::sign(tbs.clone(), &key));
        events.collect()
    };
    std::thread::scope(|scope| {
        let parts = contents.chunks(contents.len().div_ceil(cores).max(1));
        let signers: Vec<_> = parts.map(|part| scope.spawn(move || sign(part))).collect();
        let mut events = Vec::with_capacity(contents.len());
        for signer in signers {
            events.extend(signer.join().map_err(|_| "a signer panicked")??);
        }
        Ok(events)
    })
}

/// The two ways in which one `REHASH` can end: well, and badly.
pub(crate) fn rehash_outcomes() -> TestResult<(AdminAuditEvent, AdminAuditEvent)> {
    let command = signed_command("REHASH :reload now")?;
    Ok((
        audit_event_of(AdminAuditPhase::OutcomeSuccess, &command, 50)?,
        audit_event_of(AdminAuditPhase::OutcomeFailure, &command, 50)?,
    ))
}

/// What the audit log is read with.
pub(crate) struct AuditFixtureSource {
    pub(crate) scope: MaintenanceAuditScope,
    pub(crate) keys: KeyDeriver,
    pub(crate) storage: StoragePort,
}

impl StateCoreFixture {
    pub(crate) fn audit_source(&self) -> TestResult<AuditFixtureSource> {
        let owner = self.owner.as_ref().ok_or("storage owner was taken")?;
        let recovered = owner.recovered_state();
        let database = recovered.database_binding();
        Ok(AuditFixtureSource {
            scope: MaintenanceAuditScope {
                relay: RelayIdentity {
                    network_id: self.identity.network_id,
                    server_id: self.identity.server_id,
                },
                database_instance_id: database.database_instance_id(),
                server_incarnation: database.server_incarnation(),
                recovery_epoch: recovered.recovery_epoch(),
            },
            keys: KeyDeriver::new(
                StorageMasterKey::from_bytes(STORAGE_MASTER),
                database,
                recovered.storage_key_generation(),
            )?,
            storage: owner.port(),
        })
    }
}
