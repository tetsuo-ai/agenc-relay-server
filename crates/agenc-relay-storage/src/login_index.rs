//! Private login-index value codecs and two-generation transition state.

use agenc_relay_crypto::{LoginIndexDigest, LoginIndexKey, LoginIndexKeyId, derive_login_index};
use agenc_relay_types::{AccountId, NetworkId, NormalizedLogin, OpaqueCredentialId};
use subtle::ConstantTimeEq as _;

use crate::codec::{Decoder, Encoder};
use crate::{
    ExistingRecord, RecordMutation, StorageAccountingLimits, StorageError, StorageFaultSite,
    StorageMutationBatch, StorageMutationHead, StoredKey, TableId,
};

/// Fixed key of the single login-index key-state record.
pub const LOGIN_INDEX_KEY_STATE_KEY: &[u8] = b"agenc-chat/login-index-key-state/v1";
/// Exact redb key size: generation plus keyed digest.
pub(crate) const LOGIN_INDEX_STORED_KEY_BYTES: usize = 36;

/// Private generation/digest lookup key with no formatting surface.
pub struct LoginIndexStoredKey {
    generation: u32,
    digest: [u8; 32],
}

impl LoginIndexStoredKey {
    /// Binds one nonzero generation to a derived private digest.
    pub fn new(generation: u32, digest: LoginIndexDigest) -> Result<Self, StorageError> {
        if generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            generation,
            digest: *digest.expose_for_storage_key(),
        })
    }

    /// Parses the exact 36-byte private redb key.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() != LOGIN_INDEX_STORED_KEY_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let mut decoder = Decoder::new(bytes);
        let generation = decoder.u32()?;
        let digest = decoder.array()?;
        decoder.finish()?;
        if generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self { generation, digest })
    }

    /// Encodes the exact private redb key.
    pub fn encode(&self) -> Result<StoredKey, StorageError> {
        let mut encoder =
            Encoder::with_capacity(LOGIN_INDEX_STORED_KEY_BYTES, LOGIN_INDEX_STORED_KEY_BYTES)?;
        encoder.put_u32(self.generation)?;
        encoder.put_fixed(&self.digest)?;
        StoredKey::new(encoder.finish())
    }

    /// Returns the registered nonzero generation.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    fn digest_matches(&self, candidate: &[u8; 32]) -> bool {
        bool::from(self.digest.ct_eq(candidate))
    }

    fn dummy(generation: u32) -> Result<Self, StorageError> {
        if generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            generation,
            digest: [0; 32],
        })
    }

    fn same_identity(&self, other: &Self) -> bool {
        self.generation == other.generation && self.digest_matches(&other.digest)
    }
}

/// Closed login-index ownership or conflict state.
pub enum LoginIndexValueKind {
    /// Live account and OPAQUE credential binding.
    Live {
        /// Canonical public account authority.
        account_id: AccountId,
        /// Private OPAQUE lookup identity.
        opaque_credential_id: OpaqueCredentialId,
    },
    /// The login name of a deleted account, which nobody gets for a while.
    Deleted {
        /// The second at which the name is free again.
        expires_at: u64,
    },
}

/// Plaintext that repeats its private stored-key generation and digest.
pub struct LoginIndexValue {
    generation: u32,
    digest: [u8; 32],
    kind: LoginIndexValueKind,
}

impl LoginIndexValue {
    /// Constructs a value that exactly repeats its private redb key.
    pub fn new(key: &LoginIndexStoredKey, kind: LoginIndexValueKind) -> Result<Self, StorageError> {
        if matches!(kind, LoginIndexValueKind::Deleted { expires_at: 0 }) {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            generation: key.generation,
            digest: key.digest,
            kind,
        })
    }

    /// Parses one full-consumption value and checks its redb key.
    pub fn decode(encoded: &[u8], stored_key: &LoginIndexStoredKey) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let generation = decoder.u32()?;
        let digest: [u8; 32] = decoder.array()?;
        if generation != stored_key.generation || !stored_key.digest_matches(&digest) {
            return Err(StorageError::AuthenticationFailed);
        }
        let kind = match decoder.u16()? {
            1 => LoginIndexValueKind::Live {
                account_id: AccountId::parse_wire_bytes(decoder.take(24)?)
                    .map_err(|_| StorageError::InvalidEncoding)?,
                opaque_credential_id: OpaqueCredentialId::from_bytes(decoder.array()?),
            },
            2 => {
                let expires_at = decoder.u64()?;
                if expires_at == 0 {
                    return Err(StorageError::InvalidEncoding);
                }
                LoginIndexValueKind::Deleted { expires_at }
            }
            _ => return Err(StorageError::UnsupportedVersion),
        };
        decoder.finish()?;
        Ok(Self {
            generation,
            digest,
            kind,
        })
    }

    /// Encodes one canonical value.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(80, 104)?;
        encoder.put_u16(1)?;
        encoder.put_u32(self.generation)?;
        encoder.put_fixed(&self.digest)?;
        match &self.kind {
            LoginIndexValueKind::Live {
                account_id,
                opaque_credential_id,
            } => {
                encoder.put_u16(1)?;
                encoder.put_fixed(account_id.to_text().as_bytes())?;
                encoder.put_fixed(opaque_credential_id.expose_for_account_service())?;
            }
            LoginIndexValueKind::Deleted { expires_at } => {
                encoder.put_u16(2)?;
                encoder.put_u64(*expires_at)?;
            }
        }
        Ok(encoder.finish())
    }

    /// Returns the repeated generation.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }

    /// Returns the closed value arm.
    #[must_use]
    pub const fn kind(&self) -> &LoginIndexValueKind {
        &self.kind
    }
}

/// Stable or one-previous-generation login-index key state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginIndexKeyState {
    /// Only one current generation is registered.
    Stable {
        /// Nonzero current generation.
        current_generation: u32,
        /// Configured current-key ID.
        current_key_id: LoginIndexKeyId,
    },
    /// Exactly one consecutive previous generation remains.
    Transition {
        /// New current generation.
        current_generation: u32,
        /// New current-key ID.
        current_key_id: LoginIndexKeyId,
        /// Exact predecessor generation.
        previous_generation: u32,
        /// Previous-key ID.
        previous_key_id: LoginIndexKeyId,
        /// Number of remaining previous-generation entries.
        previous_entry_count: u64,
    },
}

impl LoginIndexKeyState {
    /// Creates the initial or finalized stable state.
    pub fn stable(
        current_generation: u32,
        current_key_id: LoginIndexKeyId,
    ) -> Result<Self, StorageError> {
        if current_generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self::Stable {
            current_generation,
            current_key_id,
        })
    }

    /// Starts exactly one consecutive transition.
    pub fn transition(
        previous_generation: u32,
        previous_key_id: LoginIndexKeyId,
        current_key_id: LoginIndexKeyId,
        previous_entry_count: u64,
    ) -> Result<Self, StorageError> {
        let current_generation = previous_generation
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        if previous_generation == 0 || previous_key_id == current_key_id {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self::Transition {
            current_generation,
            current_key_id,
            previous_generation,
            previous_key_id,
            previous_entry_count,
        })
    }

    /// Parses and validates the exact key-state union.
    pub fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let kind = decoder.u16()?;
        let current_generation = decoder.u32()?;
        let current_key_id = LoginIndexKeyId::from_bytes(decoder.array()?);
        let previous_generation = decoder.u32()?;
        let previous_key_id_bytes = decoder.vector_u32(32)?;
        let previous_entry_count = decoder.u64()?;
        decoder.finish()?;
        match kind {
            1 if previous_generation == 0
                && previous_key_id_bytes.is_empty()
                && previous_entry_count == 0 =>
            {
                Self::stable(current_generation, current_key_id)
            }
            2 if previous_key_id_bytes.len() == 32 => Self::transition(
                previous_generation,
                LoginIndexKeyId::from_bytes(
                    previous_key_id_bytes
                        .try_into()
                        .map_err(|_| StorageError::InvalidEncoding)?,
                ),
                current_key_id,
                previous_entry_count,
            )
            .and_then(|state| {
                if state.current_generation() == current_generation {
                    Ok(state)
                } else {
                    Err(StorageError::InvalidEncoding)
                }
            }),
            _ => Err(StorageError::InvalidEncoding),
        }
    }

    /// Encodes the exact key-state union.
    pub fn encode(self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(88, 88)?;
        encoder.put_u16(1)?;
        match self {
            Self::Stable {
                current_generation,
                current_key_id,
            } => {
                encoder.put_u16(1)?;
                encoder.put_u32(current_generation)?;
                encoder.put_fixed(current_key_id.as_bytes())?;
                encoder.put_u32(0)?;
                encoder.put_vector_u32(&[])?;
                encoder.put_u64(0)?;
            }
            Self::Transition {
                current_generation,
                current_key_id,
                previous_generation,
                previous_key_id,
                previous_entry_count,
            } => {
                encoder.put_u16(2)?;
                encoder.put_u32(current_generation)?;
                encoder.put_fixed(current_key_id.as_bytes())?;
                encoder.put_u32(previous_generation)?;
                encoder.put_vector_u32(previous_key_id.as_bytes())?;
                encoder.put_u64(previous_entry_count)?;
            }
        }
        Ok(encoder.finish())
    }

    /// Requires exact agreement with the configured current and optional previous keys.
    pub fn validate_configured_keys(
        self,
        network_id: NetworkId,
        current_key: &LoginIndexKey,
        previous_key: Option<&LoginIndexKey>,
    ) -> Result<(), StorageError> {
        match (self, previous_key) {
            (Self::Stable { current_key_id, .. }, None)
                if current_key.key_id(network_id) == current_key_id =>
            {
                Ok(())
            }
            (
                Self::Transition {
                    current_key_id,
                    previous_key_id,
                    ..
                },
                Some(previous),
            ) if current_key.key_id(network_id) == current_key_id
                && previous.key_id(network_id) == previous_key_id =>
            {
                Ok(())
            }
            _ => Err(StorageError::AuthenticationFailed),
        }
    }

    /// Returns the current generation.
    #[must_use]
    pub const fn current_generation(self) -> u32 {
        match self {
            Self::Stable {
                current_generation, ..
            }
            | Self::Transition {
                current_generation, ..
            } => current_generation,
        }
    }

    /// Returns the optional previous generation and exact remaining count.
    #[must_use]
    pub const fn previous(self) -> Option<(u32, u64)> {
        match self {
            Self::Stable { .. } => None,
            Self::Transition {
                previous_generation,
                previous_entry_count,
                ..
            } => Some((previous_generation, previous_entry_count)),
        }
    }

    /// Returns the configured current key identifier.
    #[must_use]
    pub const fn current_key_id(self) -> LoginIndexKeyId {
        match self {
            Self::Stable { current_key_id, .. } | Self::Transition { current_key_id, .. } => {
                current_key_id
            }
        }
    }

    /// Starts an offline rotation from stable state after a complete old-generation scan.
    pub fn start_rotation(
        self,
        new_key_id: LoginIndexKeyId,
        scanned_previous_entries: u64,
    ) -> Result<Self, StorageError> {
        let Self::Stable {
            current_generation,
            current_key_id,
        } = self
        else {
            return Err(StorageError::StaleState);
        };
        Self::transition(
            current_generation,
            current_key_id,
            new_key_id,
            scanned_previous_entries,
        )
    }

    /// Decrements exactly one migrated or expired previous entry.
    pub fn decrement_previous(self) -> Result<Self, StorageError> {
        let Self::Transition {
            current_generation,
            current_key_id,
            previous_generation,
            previous_key_id,
            previous_entry_count,
        } = self
        else {
            return Err(StorageError::StaleState);
        };
        Ok(Self::Transition {
            current_generation,
            current_key_id,
            previous_generation,
            previous_key_id,
            previous_entry_count: previous_entry_count
                .checked_sub(1)
                .ok_or(StorageError::StaleState)?,
        })
    }

    /// Finalizes only an exact zero-count transition.
    pub fn finish(self) -> Result<Self, StorageError> {
        let Self::Transition {
            current_generation,
            current_key_id,
            previous_entry_count: 0,
            ..
        } = self
        else {
            return Err(StorageError::StaleState);
        };
        Self::stable(current_generation, current_key_id)
    }
}

/// Fixed current-then-previous lookup schedule for one normalized login.
pub struct LoginIndexLookupSchedule {
    current: LoginIndexStoredKey,
    previous_or_dummy: LoginIndexStoredKey,
}

impl LoginIndexLookupSchedule {
    /// Derives exactly two storage lookups and verifies configured key-state agreement.
    pub fn new(
        network_id: NetworkId,
        login: &NormalizedLogin,
        state: LoginIndexKeyState,
        current_key: &LoginIndexKey,
        previous_key: Option<&LoginIndexKey>,
    ) -> Result<Self, StorageError> {
        state.validate_configured_keys(network_id, current_key, previous_key)?;
        let current = LoginIndexStoredKey::new(
            state.current_generation(),
            derive_login_index(current_key, network_id, login)?,
        )?;
        let previous_or_dummy = match (state.previous(), previous_key) {
            (Some((generation, _)), Some(previous_key)) => LoginIndexStoredKey::new(
                generation,
                derive_login_index(previous_key, network_id, login)?,
            )?,
            (None, None) => {
                let dummy = LoginIndexStoredKey::dummy(state.current_generation())?;
                if current.same_identity(&dummy) {
                    return Err(StorageError::AuthenticationFailed);
                }
                dummy
            }
            _ => return Err(StorageError::AuthenticationFailed),
        };
        Ok(Self {
            current,
            previous_or_dummy,
        })
    }

    /// Borrows the mandatory first lookup key.
    #[must_use]
    pub const fn current(&self) -> &LoginIndexStoredKey {
        &self.current
    }

    /// Borrows the mandatory second lookup key, which is a dummy in stable state.
    #[must_use]
    pub const fn previous_or_dummy(&self) -> &LoginIndexStoredKey {
        &self.previous_or_dummy
    }
}

/// Atomic start/finalize constructors for the audited key-transition state machine.
pub struct LoginIndexTransitionBatch;

impl LoginIndexTransitionBatch {
    /// Starts exactly one previous/current overlap after a complete old-generation scan.
    pub fn start(
        head: StorageMutationHead,
        accounting: StorageAccountingLimits,
        stable_state: LoginIndexKeyState,
        new_key_id: LoginIndexKeyId,
        previous_entry_count: u64,
        key_state_record: ExistingRecord,
        audit_mutation: RecordMutation,
    ) -> Result<StorageMutationBatch, StorageError> {
        let transition = stable_state.start_rotation(new_key_id, previous_entry_count)?;
        Self::build(
            head,
            accounting,
            transition,
            key_state_record,
            audit_mutation,
            StorageFaultSite::LoginIndexRotationStart,
        )
    }

    /// Finalizes only a zero-count transition and removes configured previous-key authority.
    pub fn finalize(
        head: StorageMutationHead,
        accounting: StorageAccountingLimits,
        transition_state: LoginIndexKeyState,
        key_state_record: ExistingRecord,
        audit_mutation: RecordMutation,
    ) -> Result<StorageMutationBatch, StorageError> {
        let stable = transition_state.finish()?;
        Self::build(
            head,
            accounting,
            stable,
            key_state_record,
            audit_mutation,
            StorageFaultSite::LoginIndexRotationFinish,
        )
    }

    fn build(
        head: StorageMutationHead,
        accounting: StorageAccountingLimits,
        resulting_state: LoginIndexKeyState,
        key_state_record: ExistingRecord,
        audit_mutation: RecordMutation,
        fault_site: StorageFaultSite,
    ) -> Result<StorageMutationBatch, StorageError> {
        if (
            audit_mutation.table(),
            audit_mutation.is_deletion(),
            head.advances_state,
        ) != (TableId::Audit, false, true)
        {
            return Err(StorageError::InvalidEncoding);
        }
        let key_state_mutation = RecordMutation::put(
            TableId::LoginIndexKeyState,
            StoredKey::new(LOGIN_INDEX_KEY_STATE_KEY.to_vec())?,
            1,
            Some(key_state_record),
            resulting_state.encode()?,
        )?;
        StorageMutationBatch::new(
            head,
            accounting,
            vec![key_state_mutation, audit_mutation],
            Vec::new(),
        )
        .map(|batch| batch.with_fault_site(fault_site))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dummy_key_is_equal_only_to_itself() -> Result<(), StorageError> {
        assert!(matches!(
            LoginIndexStoredKey::dummy(0),
            Err(StorageError::InvalidEncoding)
        ));
        let dummy = LoginIndexStoredKey::dummy(1)?;
        assert!(dummy.same_identity(&LoginIndexStoredKey::dummy(1)?));
        assert!(!dummy.same_identity(&LoginIndexStoredKey::dummy(2)?));
        assert!(!dummy.same_identity(&LoginIndexStoredKey {
            generation: 1,
            digest: [1; 32],
        }));
        Ok(())
    }
}
