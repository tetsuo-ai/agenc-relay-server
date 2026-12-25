//! Events that an operator caused.

use agenc_relay_crypto::{
    CryptoError, SIGNATURE_BYTES, Signature, SignatureDomain, StorageDigest, admin_audit_event_hash,
};
use agenc_relay_types::OperatorId;

use super::{AuditContent, AuditLink, AuditRecord};
use crate::encoding::Reader;
use crate::signed::MAX_COMMAND_TBS_BYTES;
use crate::{AdminCommandTbs, AdminError, RelayIdentity, SignedCommand};

/// The first field of the content.
pub(super) const KIND: u16 = 1;

/// Longest content: kind, audit key, sequence, time, phase, previous hash, operator, operator key,
/// operator signature, and the longest command.
pub(super) const MAX_EVENT_TBS_BYTES: usize =
    2 + 32 + 8 + 8 + 1 + 32 + 16 + 32 + SIGNATURE_BYTES + MAX_COMMAND_TBS_BYTES;

/// How far a command had got when the event was written.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminAuditPhase {
    /// The command changed the database, in the same transaction as this event.
    CommittedMutation = 1,
    /// The command is about to act outside the database. One of the two outcomes follows.
    Intent = 2,
    /// The action succeeded.
    OutcomeSuccess = 3,
    /// The action failed.
    OutcomeFailure = 4,
    /// The command only read.
    Observed = 5,
}

impl AdminAuditPhase {
    const ALL: [Self; 5] = [
        Self::CommittedMutation,
        Self::Intent,
        Self::OutcomeSuccess,
        Self::OutcomeFailure,
        Self::Observed,
    ];

    fn from_u8(value: u8) -> Result<Self, AdminError> {
        Self::ALL
            .into_iter()
            .find(|phase| *phase as u8 == value)
            .ok_or(AdminError::Audit)
    }
}

/// The content of an [`AdminAuditEvent`].
#[derive(Clone, Eq, PartialEq)]
pub struct AdminAuditEventTbs {
    /// The fingerprint of the audit key that signs the event.
    pub audit_key_fingerprint: [u8; 32],
    /// The number of the event in the log, from zero without gaps.
    pub audit_sequence: u64,
    /// The Unix second of the event.
    pub created_at: u64,
    /// How far the command had got.
    pub phase: AdminAuditPhase,
    /// The hash of the event before, 32 zero bytes for the first event.
    pub previous_event_hash: [u8; 32],
    /// The command, exactly as the operator signed it. It names the relay.
    pub command: SignedCommand,
}

/// An event that an operator caused.
pub type AdminAuditEvent = AuditRecord<AdminAuditEventTbs>;

impl AuditContent for AdminAuditEventTbs {
    const DOMAIN: SignatureDomain = SignatureDomain::AdminAuditEvent;

    fn encode(&self) -> Vec<u8> {
        let command = &self.command;
        let mut bytes = Vec::with_capacity(MAX_EVENT_TBS_BYTES + SIGNATURE_BYTES);
        bytes.extend(KIND.to_be_bytes());
        bytes.extend(self.audit_key_fingerprint);
        bytes.extend(self.audit_sequence.to_be_bytes());
        bytes.extend(self.created_at.to_be_bytes());
        bytes.push(self.phase as u8);
        bytes.extend(self.previous_event_hash);
        bytes.extend(command.operator_id.as_bytes());
        bytes.extend(command.operator_key_fingerprint);
        bytes.extend(command.signature.as_bytes());
        bytes.extend(command.tbs.encode());
        bytes
    }

    fn decode_exact(bytes: &[u8]) -> Result<Self, AdminError> {
        let mut reader = Reader::new(bytes);
        if reader.u16()? != KIND {
            return Err(AdminError::Audit);
        }
        Ok(Self {
            audit_key_fingerprint: reader.bytes()?,
            audit_sequence: reader.u64()?,
            created_at: reader.u64()?,
            phase: AdminAuditPhase::from_u8(reader.u8()?)?,
            previous_event_hash: reader.bytes()?,
            command: SignedCommand {
                operator_id: OperatorId::from_bytes(reader.bytes()?),
                operator_key_fingerprint: reader.bytes()?,
                signature: Signature::from_slice(&reader.bytes::<SIGNATURE_BYTES>()?)
                    .map_err(|_| AdminError::Audit)?,
                tbs: AdminCommandTbs::decode_exact(reader.rest())?,
            },
        })
    }

    fn hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
        admin_audit_event_hash(encoded)
    }

    fn relay(&self) -> RelayIdentity {
        self.command.tbs.relay
    }

    fn audit_key_fingerprint(&self) -> [u8; 32] {
        self.audit_key_fingerprint
    }
}

impl AdminAuditEvent {
    /// The place of the event in the chain.
    #[must_use]
    pub const fn link(&self) -> AuditLink {
        AuditLink {
            audit_sequence: self.tbs.audit_sequence,
            previous_event_hash: self.tbs.previous_event_hash,
            event_hash: self.hash,
        }
    }
}
