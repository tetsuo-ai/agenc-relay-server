//! The rows of the login index, and the change of its key.
//!
//! The index says which account a login name belongs to. A row lies under a hash of the login name
//! that is made with a secret key, so the database does not say what the name is. The operator can
//! change the key while the relay does not run. Then the old key is kept until no row needs it: a
//! row moves to the new key when somebody proves the password of its login.

use agenc_relay_crypto::{LoginIndexDigest, LoginIndexKey, LoginIndexKeyId};
use agenc_relay_types::{AccountId, NetworkId, OpaqueCredentialId};

use crate::codec::{Decoder, Encoder};
use crate::{
    ExistingRecord, RecordMutation, StorageAccountingLimits, StorageError, StorageFaultSite,
    StorageMutationBatch, StorageMutationHead, StoredKey, TableId,
};

/// The key of the only row of its table, which says what keys the index uses.
pub const LOGIN_INDEX_KEY_STATE_KEY: &[u8] = b"agenc-chat/login-index-key-state/v1";
pub(crate) const LOGIN_INDEX_STORED_KEY_BYTES: usize = 36;
const LOGIN_INDEX_VALUE_BYTES: usize = 96;
const LOGIN_INDEX_KEY_STATE_BYTES: usize = 88;

/// The key of a row: which key of the index made the hash, and the hash of the login name.
pub struct LoginIndexStoredKey {
    generation: u32,
    digest: [u8; 32],
}

impl LoginIndexStoredKey {
    /// Makes the key of a row. Generations count from 1.
    pub fn new(generation: u32, digest: LoginIndexDigest) -> Result<Self, StorageError> {
        if generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            generation,
            digest: *digest.expose_for_storage_key(),
        })
    }

    /// Reads the key of a row.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(bytes);
        let generation = decoder.u32()?;
        let digest = decoder.array()?;
        decoder.finish()?;
        if generation == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self { generation, digest })
    }

    /// Writes the key of a row.
    pub fn encode(&self) -> Result<StoredKey, StorageError> {
        let mut encoder =
            Encoder::with_capacity(LOGIN_INDEX_STORED_KEY_BYTES, LOGIN_INDEX_STORED_KEY_BYTES)?;
        encoder.put_u32(self.generation)?;
        encoder.put_fixed(&self.digest)?;
        StoredKey::new(encoder.finish())
    }

    /// Returns which key of the index made the hash.
    #[must_use]
    pub const fn generation(&self) -> u32 {
        self.generation
    }
}

/// What a row says about a login name.
pub enum LoginIndexValueKind {
    /// It belongs to an account.
    Live {
        /// The account.
        account_id: AccountId,
        /// Names the password record of the account.
        opaque_credential_id: OpaqueCredentialId,
    },
    /// The login name of a deleted account, which nobody gets for a while.
    Deleted {
        /// The second at which the name is free again.
        expires_at: u64,
    },
}

/// A row. It repeats its key.
pub struct LoginIndexValue {
    generation: u32,
    digest: [u8; 32],
    kind: LoginIndexValueKind,
}

impl LoginIndexValue {
    /// Makes the row that lies under this key.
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

    /// Reads the row that lies under this key.
    pub fn decode(encoded: &[u8], stored_key: &LoginIndexStoredKey) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let generation = decoder.u32()?;
        let digest: [u8; 32] = decoder.array()?;
        if generation != stored_key.generation || digest != stored_key.digest {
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

    /// Writes the row.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(LOGIN_INDEX_VALUE_BYTES, LOGIN_INDEX_VALUE_BYTES)?;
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

    /// Returns what the row says.
    #[must_use]
    pub const fn kind(&self) -> &LoginIndexValueKind {
        &self.kind
    }
}

/// Which keys the index uses: one, or two while the key is being changed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoginIndexKeyState {
    /// There is one key.
    Stable {
        /// The number of the key. The first one is 1.
        current_generation: u32,
        /// Names the key.
        current_key_id: LoginIndexKeyId,
    },
    /// The key is being changed.
    Transition {
        /// The number of the new key, one more than that of the old one.
        current_generation: u32,
        /// Names the new key.
        current_key_id: LoginIndexKeyId,
        /// The number of the old key.
        previous_generation: u32,
        /// Names the old key.
        previous_key_id: LoginIndexKeyId,
        /// How many rows still need the old key.
        previous_entry_count: u64,
    },
}

impl LoginIndexKeyState {
    /// Makes the state with one key.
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

    /// Makes the state with two keys, of which so many rows need the old one.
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

    /// Reads the state.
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

    /// Writes the state.
    pub fn encode(self) -> Result<Vec<u8>, StorageError> {
        let mut encoder =
            Encoder::with_capacity(LOGIN_INDEX_KEY_STATE_BYTES, LOGIN_INDEX_KEY_STATE_BYTES)?;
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

    /// Refuses if the configuration has other keys, or an old one that is not needed.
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

    /// Returns the number of the present key.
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

    /// Returns the number of the old key and how many rows need it, while the key is being changed.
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

    /// Returns the name of the present key.
    #[must_use]
    pub const fn current_key_id(self) -> LoginIndexKeyId {
        match self {
            Self::Stable { current_key_id, .. } | Self::Transition { current_key_id, .. } => {
                current_key_id
            }
        }
    }

    /// Returns the state in which the change to a new key begins. All rows need the old key then.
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

    /// Returns the state after a row under the old key has moved or is gone.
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

    /// Returns the state without the old key. No row may need it any more.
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

/// Makes the batches that begin and end a change of the key. Each has the new state and the event for
/// the audit log.
pub struct LoginIndexTransitionBatch;

impl LoginIndexTransitionBatch {
    /// Makes the batch that begins a change. So many rows need the old key then.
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

    /// Makes the batch that ends a change. No row may need the old key any more.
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
