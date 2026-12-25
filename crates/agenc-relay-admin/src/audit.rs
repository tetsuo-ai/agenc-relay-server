//! The audit log: signed records that form one chain.

mod checkpoint;
mod event;
mod export;
mod maintenance;

use agenc_relay_crypto::{
    CryptoError, PublicKey, SIGNATURE_BYTES, Signature, SignatureDomain, SigningKey, StorageDigest,
    sign, verify,
};

pub use checkpoint::{AdminAuditCheckpoint, AdminAuditCheckpointTbs};
pub use event::{AdminAuditEvent, AdminAuditEventTbs, AdminAuditPhase};
pub use export::{MAX_AUDIT_EXPORT_RECORDS, render_export};
pub use maintenance::{
    MaintenanceAuditEvent, MaintenanceAuditEventTbs, MaintenanceAuditPosition,
    MaintenanceAuditScope, MaintenanceKeyState, MaintenanceOperation, MaintenanceTransition,
};

use crate::{AdminError, RelayIdentity};

/// Longest encoding of an audit event: the longest content and its signature.
pub const MAX_AUDIT_EVENT_BYTES: usize = event::MAX_EVENT_TBS_BYTES + SIGNATURE_BYTES;

/// What one kind of audit record says.
pub trait AuditContent: Sized {
    /// The purpose for which the hash of the content is signed.
    const DOMAIN: SignatureDomain;

    /// Writes the one encoding of the content.
    fn encode(&self) -> Vec<u8>;

    /// Reads the encoding. A content that contradicts itself is refused.
    fn decode_exact(bytes: &[u8]) -> Result<Self, AdminError>;

    /// Hashes the encoding.
    fn hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError>;

    /// The relay whose log holds the record.
    fn relay(&self) -> RelayIdentity;

    /// The fingerprint of the audit key that signs the record.
    fn audit_key_fingerprint(&self) -> [u8; 32];
}

/// One record of the audit log: a content and the signature of the audit key over its hash.
///
/// Signing is randomized: two records with the same content have different signatures. Compare
/// contents or hashes. The records themselves cannot be compared.
///
/// ```compile_fail
/// fn require_comparable<T: PartialEq>() {}
/// require_comparable::<agenc_relay_admin::AdminAuditCheckpoint>();
/// ```
#[derive(Clone)]
pub struct AuditRecord<T> {
    tbs: T,
    hash: [u8; 32],
    signature: Signature,
}

impl<T: AuditContent> AuditRecord<T> {
    /// Signs a content with the audit key that it names.
    pub fn sign(tbs: T, audit_key: &SigningKey) -> Result<Self, AdminError> {
        if audit_key.public_key().fingerprint() != tbs.audit_key_fingerprint() {
            return Err(AdminError::Signature);
        }
        let encoded = tbs.encode();
        // What could not be read back is not signed either.
        T::decode_exact(&encoded)?;
        let hash = content_hash::<T>(&encoded)?;
        let signature = sign(audit_key, T::DOMAIN, &hash).map_err(|_| AdminError::Entropy)?;
        Ok(Self {
            tbs,
            hash,
            signature,
        })
    }

    /// Checks that the record belongs to this relay and that this audit key signed it.
    ///
    /// The place in the log is not checked, see [`AuditChainCursor`].
    pub fn verify(&self, relay: RelayIdentity, audit_key: &PublicKey) -> Result<(), AdminError> {
        if self.tbs.relay() != relay {
            return Err(AdminError::Audit);
        }
        if self.tbs.audit_key_fingerprint() != audit_key.fingerprint() {
            return Err(AdminError::Signature);
        }
        verify(audit_key, T::DOMAIN, &self.hash, &self.signature).map_err(|_| AdminError::Signature)
    }

    /// The content.
    #[must_use]
    pub const fn tbs(&self) -> &T {
        &self.tbs
    }

    /// The hash of the content. The next record of the same chain names it.
    #[must_use]
    pub const fn hash(&self) -> [u8; 32] {
        self.hash
    }

    /// Writes the content, then the signature.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = self.tbs.encode();
        bytes.extend(self.signature.as_bytes());
        bytes
    }

    /// Reads a record. Only [`Self::verify`] tells whether the signature is right.
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, AdminError> {
        let (content, signature) = bytes
            .split_last_chunk::<SIGNATURE_BYTES>()
            .ok_or(AdminError::Audit)?;
        Ok(Self {
            hash: content_hash::<T>(content)?,
            tbs: T::decode_exact(content)?,
            signature: Signature::from_slice(signature).map_err(|_| AdminError::Audit)?,
        })
    }
}

fn content_hash<T: AuditContent>(encoded: &[u8]) -> Result<[u8; 32], AdminError> {
    T::hash(encoded)
        .map(|digest| *digest.as_bytes())
        .map_err(|_| AdminError::Audit)
}

/// One event of the audit log. Both kinds share one chain.
#[derive(Clone)]
pub enum AuditEvent {
    /// Something that an operator caused.
    Admin(AdminAuditEvent),
    /// Maintenance while the relay was stopped.
    Maintenance(MaintenanceAuditEvent),
}

impl AuditEvent {
    /// Reads an event. Its first two bytes tell the kind.
    pub fn decode_exact(bytes: &[u8]) -> Result<Self, AdminError> {
        match bytes.first_chunk().map(|kind| u16::from_be_bytes(*kind)) {
            Some(event::KIND) => AuditRecord::decode_exact(bytes).map(Self::Admin),
            Some(maintenance::KIND) => AuditRecord::decode_exact(bytes).map(Self::Maintenance),
            _ => Err(AdminError::Audit),
        }
    }

    /// Writes the event.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Admin(event) => event.encode(),
            Self::Maintenance(event) => event.encode(),
        }
    }

    /// The number of the kind: 1 for administration, 2 for maintenance.
    #[must_use]
    pub const fn kind(&self) -> u16 {
        match self {
            Self::Admin(_) => event::KIND,
            Self::Maintenance(_) => maintenance::KIND,
        }
    }

    /// The fingerprint of the audit key that signed the event.
    #[must_use]
    pub fn audit_key_fingerprint(&self) -> [u8; 32] {
        match self {
            Self::Admin(event) => event.tbs().audit_key_fingerprint(),
            Self::Maintenance(event) => event.tbs().audit_key_fingerprint(),
        }
    }

    /// The Unix second of the event.
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        match self {
            Self::Admin(event) => event.tbs().created_at,
            Self::Maintenance(event) => event.tbs().position.created_at(),
        }
    }

    /// The place of the event in the chain.
    #[must_use]
    pub const fn link(&self) -> AuditLink {
        match self {
            Self::Admin(event) => event.link(),
            Self::Maintenance(event) => event.link(),
        }
    }

    /// Checks that the event belongs to this relay and that this audit key signed it.
    pub fn verify(&self, relay: RelayIdentity, audit_key: &PublicKey) -> Result<(), AdminError> {
        match self {
            Self::Admin(event) => event.verify(relay, audit_key),
            Self::Maintenance(event) => event.verify(relay, audit_key),
        }
    }
}

/// The place of an event in the chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditLink {
    /// The number of the event, from zero without gaps.
    pub audit_sequence: u64,
    /// The hash of the event before it, 32 zero bytes for the first event.
    pub previous_event_hash: [u8; 32],
    /// The hash of the event itself.
    pub event_hash: [u8; 32],
}

/// The end of a chain of events: what the next event has to say about its place.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditChainCursor {
    /// The hash of the last event.
    pub previous_event_hash: [u8; 32],
    /// The number of the next event.
    pub next_sequence: u64,
}

impl AuditChainCursor {
    /// The start of an empty log.
    #[must_use]
    pub const fn genesis() -> Self {
        Self {
            previous_event_hash: [0; 32],
            next_sequence: 0,
        }
    }

    /// The place after the events that a checkpoint stands for.
    #[must_use]
    pub const fn after_checkpoint(checkpoint: &AdminAuditCheckpointTbs) -> Self {
        Self {
            previous_event_hash: checkpoint.deleted_last_event_hash,
            next_sequence: checkpoint.next_retained_sequence,
        }
    }

    /// Moves past the next event. An event with another place is refused.
    pub fn advance(self, link: AuditLink) -> Result<Self, AdminError> {
        if link.audit_sequence != self.next_sequence
            || link.previous_event_hash != self.previous_event_hash
        {
            return Err(AdminError::Audit);
        }
        Ok(Self {
            previous_event_hash: link.event_hash,
            next_sequence: self.next_sequence.checked_add(1).ok_or(AdminError::Audit)?,
        })
    }
}

#[cfg(test)]
mod tests;
