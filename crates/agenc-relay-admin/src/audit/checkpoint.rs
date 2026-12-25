//! Checkpoints: what remains of old events after they are deleted.

use agenc_relay_crypto::{
    CryptoError, SignatureDomain, StorageDigest, admin_audit_checkpoint_hash,
};

use super::{AuditContent, AuditRecord};
use crate::encoding::Reader;
use crate::{AdminError, RelayIdentity};

/// The first field of the content.
const LAYOUT: u16 = 1;

/// The content of an [`AdminAuditCheckpoint`]. The checkpoints form a chain of their own.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdminAuditCheckpointTbs {
    /// The relay whose events were deleted.
    pub relay: RelayIdentity,
    /// The fingerprint of the audit key that signs the checkpoint.
    pub audit_key_fingerprint: [u8; 32],
    /// The number of the checkpoint, from zero without gaps.
    pub checkpoint_sequence: u64,
    /// The Unix second of the deletion.
    pub created_at: u64,
    /// The number of the first deleted event.
    pub deleted_first_sequence: u64,
    /// The number of the last deleted event.
    pub deleted_last_sequence: u64,
    /// How many events were deleted: everything from the first to the last.
    pub deleted_count: u64,
    /// The hash of the last deleted event. The event after it names this hash.
    pub deleted_last_event_hash: [u8; 32],
    /// The number of the event after the last deleted one.
    pub next_retained_sequence: u64,
    /// The hash of the checkpoint before, 32 zero bytes for the first checkpoint.
    pub previous_checkpoint_hash: [u8; 32],
}

/// The signed record that takes the place of deleted events.
pub type AdminAuditCheckpoint = AuditRecord<AdminAuditCheckpointTbs>;

impl AdminAuditCheckpointTbs {
    /// Whether the numbers fit together.
    fn is_consistent(&self) -> bool {
        self.deleted_count > 0
            && self.deleted_last_sequence.checked_add(1) == Some(self.next_retained_sequence)
            && self
                .deleted_first_sequence
                .checked_add(self.deleted_count)
                .is_some_and(|next| next == self.next_retained_sequence)
            && (self.checkpoint_sequence > 0 || self.previous_checkpoint_hash == [0; 32])
    }
}

impl AuditContent for AdminAuditCheckpointTbs {
    const DOMAIN: SignatureDomain = SignatureDomain::AdminAuditCheckpoint;

    fn encode(&self) -> Vec<u8> {
        [
            LAYOUT.to_be_bytes().as_slice(),
            &self.relay.to_bytes(),
            &self.audit_key_fingerprint,
            &self.checkpoint_sequence.to_be_bytes(),
            &self.created_at.to_be_bytes(),
            &self.deleted_first_sequence.to_be_bytes(),
            &self.deleted_last_sequence.to_be_bytes(),
            &self.deleted_count.to_be_bytes(),
            &self.deleted_last_event_hash,
            &self.next_retained_sequence.to_be_bytes(),
            &self.previous_checkpoint_hash,
        ]
        .concat()
    }

    fn decode_exact(bytes: &[u8]) -> Result<Self, AdminError> {
        let mut reader = Reader::new(bytes);
        let layout = reader.u16()?;
        let tbs = Self {
            relay: RelayIdentity::read(&mut reader)?,
            audit_key_fingerprint: reader.bytes()?,
            checkpoint_sequence: reader.u64()?,
            created_at: reader.u64()?,
            deleted_first_sequence: reader.u64()?,
            deleted_last_sequence: reader.u64()?,
            deleted_count: reader.u64()?,
            deleted_last_event_hash: reader.bytes()?,
            next_retained_sequence: reader.u64()?,
            previous_checkpoint_hash: reader.bytes()?,
        };
        reader.finish()?;
        if layout != LAYOUT || !tbs.is_consistent() {
            return Err(AdminError::Audit);
        }
        Ok(tbs)
    }

    fn hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
        admin_audit_checkpoint_hash(encoded)
    }

    fn relay(&self) -> RelayIdentity {
        self.relay
    }

    fn audit_key_fingerprint(&self) -> [u8; 32] {
        self.audit_key_fingerprint
    }
}
