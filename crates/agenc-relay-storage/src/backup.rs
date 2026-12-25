//! Authenticated, bounded, streaming backup format and verification.

use std::io::{BufRead as _, BufReader, Read, Write};

use agenc_relay_crypto::{
    BackupStreamHasher, DatabaseBinding, OpenedStoragePlaintext, PUBLIC_KEY_BYTES, PublicKey,
    RollbackGuardRootKey, SIGNATURE_BYTES, Signature, SignatureDomain, SigningKey, StorageDigest,
    StorageIntegrityContext, StorageIntegrityKeys, StorageMasterKey, derive_storage_integrity_keys,
    sign, verify,
};

use crate::codec::{Decoder, Encoder};
use crate::control::verify_guard_pair;
use crate::{
    DATABASE_HEADER_BYTES, DatabaseHeader, IntegrityCheckpoint, IntegrityManifest,
    LoginIndexKeyState, LoginIndexStoredKey, NONCE_RESERVATION_BYTES, NonceReservationState,
    ROLLBACK_GUARD_BYTES, RollbackGuard, SealedRecord, StateMeta, StorageError,
    StorageFaultBoundary, StorageFaultInjector, StorageFaultSite, StoredKey, TableId,
    logical_record_charge,
};

const BACKUP_MAGIC: &[u8; 21] = b"AGENC-ARCD-BACKUP-V1\0";
const BACKUP_FORMAT: u16 = 1;
const BACKUP_HEADER_BYTES: usize =
    2 + DATABASE_HEADER_BYTES + NONCE_RESERVATION_BYTES + ROLLBACK_GUARD_BYTES + 8 + 16 + 32;
/// Record count, digest of the signed bytes, public key of the signer and its signature.
const BACKUP_TRAILER_BYTES: usize = 8 + 32 + PUBLIC_KEY_BYTES + SIGNATURE_BYTES;
pub(crate) const BACKUP_RECORDS_OFFSET: u64 = 21 + 4 + BACKUP_HEADER_BYTES as u64;
pub(crate) const BACKUP_TRAILER_FRAME_BYTES: u64 = 4 + BACKUP_TRAILER_BYTES as u64;
/// Bytes of a backup that holds no record: magic, header and trailer.
pub const BACKUP_FIXED_STREAM_BYTES: u64 = BACKUP_RECORDS_OFFSET + BACKUP_TRAILER_FRAME_BYTES;
/// Largest encoded record body: table, key length, key, schema, sealed length,
/// and the sealed bytes, matching `BackupRecord::encode` field for field.
pub(crate) const MAX_BACKUP_RECORD_BYTES: usize =
    2 + 4 + crate::MAX_STORED_KEY_BYTES + 4 + 4 + crate::MAX_SEALED_RECORD_BYTES;
/// Greatest number of trusted signing keys one verification accepts.
pub const MAX_BACKUP_TRUST_KEYS: usize = 1_024;
/// Bytes a stream adds over the logical record charge: the 4-byte frame length prefix
/// and the 4-byte record-schema field.
pub(crate) const BACKUP_RECORD_OVERHEAD_BYTES: u64 = 8;
const STATE_META_KEY: &[u8] = b"agenc-chat/state-meta/v1";
const KEY_CHECK_KEY: &[u8] = b"agenc-chat/key-check/v1";

/// Complete signed-backup boundary metadata.
///
/// The header names the key that signs the backup by its fingerprint; the public key
/// itself follows in the trailer.
pub struct BackupHeader {
    source_header: DatabaseHeader,
    source_nonce_reservation: NonceReservationState,
    source_rollback_guard: RollbackGuard,
    created_at: u64,
    backup_id: [u8; 16],
    signing_key: [u8; 32],
}

impl BackupHeader {
    /// Describes one verified source boundary, to be signed by the key with the
    /// fingerprint `signing_key`.
    pub fn new(
        source_header: DatabaseHeader,
        source_nonce_reservation: NonceReservationState,
        source_rollback_guard: RollbackGuard,
        created_at: u64,
        backup_id: [u8; 16],
        signing_key: [u8; 32],
    ) -> Result<Self, StorageError> {
        verify_guard_pair(
            &source_header,
            &source_nonce_reservation,
            &source_rollback_guard,
        )?;
        Ok(Self {
            source_header,
            source_nonce_reservation,
            source_rollback_guard,
            created_at,
            backup_id,
            signing_key,
        })
    }

    /// Encodes the exact fixed backup header.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(BACKUP_HEADER_BYTES, BACKUP_HEADER_BYTES)?;
        encoder.put_u16(BACKUP_FORMAT)?;
        encoder.put_fixed(&self.source_header.encode()?)?;
        encoder.put_fixed(&self.source_nonce_reservation.encode()?)?;
        encoder.put_fixed(&self.source_rollback_guard.encode()?)?;
        encoder.put_u64(self.created_at)?;
        encoder.put_fixed(&self.backup_id)?;
        encoder.put_fixed(&self.signing_key)?;
        Ok(encoder.finish())
    }

    fn decode(encoded: &[u8], guard_root: &RollbackGuardRootKey) -> Result<Self, StorageError> {
        if encoded.len() != BACKUP_HEADER_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != BACKUP_FORMAT {
            return Err(StorageError::UnsupportedVersion);
        }
        let source_header = DatabaseHeader::decode(decoder.take(DATABASE_HEADER_BYTES)?)?;
        let keys = derive_storage_integrity_keys(
            guard_root,
            StorageIntegrityContext::new(
                source_header.tbs().network_id,
                source_header.tbs().server_id,
                source_header.tbs().database_instance_id,
            ),
        )?;
        let source_nonce_reservation = NonceReservationState::decode_and_verify(
            decoder.take(NONCE_RESERVATION_BYTES)?,
            &keys,
        )?;
        let source_rollback_guard =
            RollbackGuard::decode_and_verify(decoder.take(ROLLBACK_GUARD_BYTES)?, &keys)?;
        let created_at = decoder.u64()?;
        let backup_id = decoder.array()?;
        let signing_key = decoder.array()?;
        decoder.finish()?;
        verify_guard_pair(
            &source_header,
            &source_nonce_reservation,
            &source_rollback_guard,
        )?;
        Ok(Self {
            source_header,
            source_nonce_reservation,
            source_rollback_guard,
            created_at,
            backup_id,
            signing_key,
        })
    }

    /// Returns the source database header.
    #[must_use]
    pub const fn source_header(&self) -> &DatabaseHeader {
        &self.source_header
    }

    /// Returns the source reservation boundary.
    #[must_use]
    pub const fn source_nonce_reservation(&self) -> &NonceReservationState {
        &self.source_nonce_reservation
    }

    /// Returns the embedded rollback guard.
    #[must_use]
    pub const fn source_rollback_guard(&self) -> &RollbackGuard {
        &self.source_rollback_guard
    }

    /// Returns the fingerprint of the key that signs the backup.
    #[must_use]
    pub const fn signing_key(&self) -> [u8; 32] {
        self.signing_key
    }

    /// Returns the authenticated backup creation second.
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Returns the authenticated random identity used in the published name.
    #[must_use]
    pub const fn backup_id(&self) -> [u8; 16] {
        self.backup_id
    }
}

/// One numbered-table record in canonical backup order.
pub struct BackupRecord {
    table: TableId,
    stored_key: StoredKey,
    record_schema: u32,
    sealed_record: Vec<u8>,
}

impl BackupRecord {
    /// Validates duplicated envelope fields and owns one complete row.
    pub fn new(
        table: TableId,
        stored_key: StoredKey,
        record_schema: u32,
        sealed_record: Vec<u8>,
    ) -> Result<Self, StorageError> {
        let sealed = SealedRecord::decode(&sealed_record)?;
        if record_schema == 0 || sealed.table() != table || sealed.record_schema() != record_schema
        {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            table,
            stored_key,
            record_schema,
            sealed_record,
        })
    }

    /// Parses one full-consumption record body.
    pub fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        if encoded.len() > MAX_BACKUP_RECORD_BYTES {
            return Err(StorageError::LimitExceeded);
        }
        let mut decoder = Decoder::new(encoded);
        let table = TableId::from_u16(decoder.u16()?)?;
        let stored_key = StoredKey::new(decoder.vector_u32(crate::MAX_STORED_KEY_BYTES)?.to_vec())?;
        let record_schema = decoder.u32()?;
        let sealed_record = decoder.vector_u32(crate::MAX_SEALED_RECORD_BYTES)?.to_vec();
        decoder.finish()?;
        Self::new(table, stored_key, record_schema, sealed_record)
    }

    /// Encodes one canonical record body, excluding its outer length.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let capacity = 14_usize
            .checked_add(self.stored_key.as_bytes().len())
            .and_then(|bytes| bytes.checked_add(self.sealed_record.len()))
            .ok_or(StorageError::Overflow)?;
        let mut encoder = Encoder::with_capacity(capacity, MAX_BACKUP_RECORD_BYTES)?;
        encoder.put_u16(self.table.as_u16())?;
        encoder.put_vector_u32(self.stored_key.as_bytes())?;
        encoder.put_u32(self.record_schema)?;
        encoder.put_vector_u32(&self.sealed_record)?;
        Ok(encoder.finish())
    }

    /// Returns the registered table.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    /// Borrows the exact redb key.
    #[must_use]
    pub const fn stored_key(&self) -> &StoredKey {
        &self.stored_key
    }

    /// Returns the repeated record schema.
    #[must_use]
    pub const fn record_schema(&self) -> u32 {
        self.record_schema
    }

    /// Borrows the complete sealed envelope.
    #[must_use]
    pub fn sealed_record(&self) -> &[u8] {
        &self.sealed_record
    }
}

/// Last frame of a backup.
///
/// Signing is randomized, so two backups of the same rows end in different signatures.
/// Whoever compares backups compares their digests.
struct BackupTrailer {
    /// Exact number of numbered rows.
    record_count: u64,
    /// SHA-256 of all bytes before the trailer length.
    stream_digest: StorageDigest,
    /// Key whose fingerprint the header names.
    signing_key: PublicKey,
    /// Signature over the digest.
    signature: Signature,
}

impl BackupTrailer {
    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(BACKUP_TRAILER_BYTES, BACKUP_TRAILER_BYTES)?;
        encoder.put_u64(self.record_count)?;
        encoder.put_fixed(self.stream_digest.as_bytes())?;
        encoder.put_fixed(self.signing_key.as_bytes())?;
        encoder.put_fixed(self.signature.as_bytes())?;
        Ok(encoder.finish())
    }

    fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        if encoded.len() != BACKUP_TRAILER_BYTES {
            return Err(StorageError::InvalidEncoding);
        }
        let mut decoder = Decoder::new(encoded);
        let value = Self {
            record_count: decoder.u64()?,
            stream_digest: StorageDigest::from_bytes(decoder.array()?),
            signing_key: PublicKey::from_slice(decoder.take(PUBLIC_KEY_BYTES)?)?,
            signature: Signature::from_slice(decoder.take(SIGNATURE_BYTES)?)?,
        };
        decoder.finish()?;
        Ok(value)
    }
}

/// Streaming writer that never retains record bodies after they are emitted.
pub struct BackupStreamWriter<W: Write> {
    output: W,
    hasher: BackupStreamHasher,
    record_count: u64,
    previous: Option<(TableId, Vec<u8>)>,
    signing_key: [u8; 32],
}

impl<W: Write> BackupStreamWriter<W> {
    /// Writes the magic and fixed verified header of a stream of at most `maximum_bytes`.
    pub fn start(
        mut output: W,
        header: &BackupHeader,
        maximum_bytes: u64,
    ) -> Result<Self, StorageError> {
        let mut hasher = signed_bytes_hasher(maximum_bytes)?;
        write_hashed(&mut output, &mut hasher, BACKUP_MAGIC)?;
        let header_bytes = header.encode()?;
        write_hashed(
            &mut output,
            &mut hasher,
            &u32::try_from(header_bytes.len())
                .map_err(|_| StorageError::Overflow)?
                .to_be_bytes(),
        )?;
        write_hashed(&mut output, &mut hasher, &header_bytes)?;
        Ok(Self {
            output,
            hasher,
            record_count: 0,
            previous: None,
            signing_key: header.signing_key(),
        })
    }

    /// Appends one strictly increasing table/key record.
    pub fn write_record(&mut self, record: &BackupRecord) -> Result<(), StorageError> {
        let identity = (record.table(), record.stored_key().as_bytes());
        if self
            .previous
            .as_ref()
            .is_some_and(|(table, key)| (*table, key.as_slice()) >= identity)
        {
            return Err(StorageError::InvalidEncoding);
        }
        let encoded = record.encode()?;
        let length = u32::try_from(encoded.len()).map_err(|_| StorageError::Overflow)?;
        write_hashed(&mut self.output, &mut self.hasher, &length.to_be_bytes())?;
        write_hashed(&mut self.output, &mut self.hasher, &encoded)?;
        self.record_count = self
            .record_count
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        self.previous = Some((record.table(), record.stored_key().as_bytes().to_vec()));
        Ok(())
    }

    /// Signs the complete prefix and writes the fixed trailer outside the digest.
    ///
    /// The key must be the one the header names.
    pub fn finish(mut self, signing_key: &SigningKey) -> Result<(W, BackupReceipt), StorageError> {
        let public_key = signing_key.public_key();
        if public_key.fingerprint() != self.signing_key {
            return Err(StorageError::AuthenticationFailed);
        }
        let stream_bytes = self
            .hasher
            .bytes_seen()
            .checked_add(BACKUP_TRAILER_FRAME_BYTES)
            .ok_or(StorageError::Overflow)?;
        let stream_digest = self.hasher.finalize();
        let trailer = BackupTrailer {
            record_count: self.record_count,
            stream_digest,
            signing_key: public_key,
            signature: sign(
                signing_key,
                SignatureDomain::BackupSignature,
                stream_digest.as_bytes(),
            )?,
        };
        self.output
            .write_all(&(BACKUP_TRAILER_BYTES as u32).to_be_bytes())
            .map_err(io_rejected)?;
        self.output
            .write_all(&trailer.encode()?)
            .map_err(io_rejected)?;
        self.output.flush().map_err(io_rejected)?;
        Ok((
            self.output,
            BackupReceipt {
                stream_bytes,
                record_count: trailer.record_count,
                stream_digest,
            },
        ))
    }
}

/// One signing key that the operator's trust manifest allows, and the time it may sign for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackupTrustKey {
    fingerprint: [u8; 32],
    not_before: u64,
    not_after: u64,
}

impl BackupTrustKey {
    /// Trusts the key with this fingerprint for backups created at
    /// `not_before <= created_at < not_after`, in Unix seconds.
    ///
    /// The interval is a policy over the backup header's *claimed* creation
    /// time, which the same key signs. Restore accepts a backup when that
    /// claimed time lies in the interval of the retained key that signed it;
    /// nothing in the format proves the backup existed inside the interval,
    /// and a holder of the private key can sign a header with any earlier
    /// time. The interval therefore limits which claims a retained key may
    /// vouch for; it is not protection against a key compromised after
    /// `not_after`. The independent controls are the protected trust manifest
    /// itself (a key whose row is removed verifies nothing), the exact
    /// current rollback-guard boundary the restore command compares against,
    /// backup custody, and the disaster-recovery generation pins.
    pub const fn new(
        fingerprint: [u8; 32],
        not_before: u64,
        not_after: u64,
    ) -> Result<Self, StorageError> {
        if not_before >= not_after {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            fingerprint,
            not_before,
            not_after,
        })
    }

    /// Whether this is the key with that fingerprint, and the signed, claimed
    /// creation time lies in its interval. This is the only time check
    /// restore performs: no external clock, receipt, or timestamp authority
    /// is consulted (documented in the operator guide).
    #[must_use]
    pub fn accepts(&self, fingerprint: &[u8; 32], created_at: u64) -> bool {
        self.fingerprint == *fingerprint
            && created_at >= self.not_before
            && created_at < self.not_after
    }
}

/// Authenticated facts returned after a complete backup verification pass.
pub struct VerifiedBackup {
    /// Embedded source boundary.
    pub header: BackupHeader,
    /// Length, row count and digest of the verified stream.
    pub receipt: BackupReceipt,
    /// Recomputed logical database charge.
    pub logical_database_bytes: u64,
    /// Authenticated source StateMeta.
    pub state_meta: StateMeta,
}

struct BackupReconstruction {
    key_check_count: u8,
    state_meta_count: u8,
    login_key_state: Option<LoginIndexKeyState>,
    login_generations: [Option<(u32, u64)>; 2],
    construction_count: u8,
    manifest_count: u64,
    first_manifest_sequence: Option<u64>,
    first_manifest_previous_hash: Option<StorageDigest>,
    last_manifest_sequence: Option<u64>,
    last_manifest_hash: Option<StorageDigest>,
    last_manifest_state_generation: Option<u64>,
    checkpoints: Vec<CheckpointFacts>,
}

#[derive(Clone, Copy)]
struct CheckpointFacts {
    cut_manifest_sequence: u64,
    checkpoint_hash: StorageDigest,
    previous_checkpoint_hash: StorageDigest,
    cut_manifest_hash: StorageDigest,
}

impl BackupReconstruction {
    fn new() -> Self {
        Self {
            key_check_count: 0,
            state_meta_count: 0,
            login_key_state: None,
            login_generations: [None, None],
            construction_count: 0,
            manifest_count: 0,
            first_manifest_sequence: None,
            first_manifest_previous_hash: None,
            last_manifest_sequence: None,
            last_manifest_hash: None,
            last_manifest_state_generation: None,
            checkpoints: Vec::with_capacity(2),
        }
    }

    fn observe(
        &mut self,
        record: &BackupRecord,
        plaintext: &[u8],
        database_instance_id: agenc_relay_types::DatabaseId,
    ) -> Result<(), StorageError> {
        match record.table() {
            TableId::KeyCheck => {
                self.key_check_count = self
                    .key_check_count
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?;
            }
            TableId::LoginIndex => {
                let key = LoginIndexStoredKey::decode(record.stored_key().as_bytes())?;
                let _value = crate::LoginIndexValue::decode(plaintext, &key)?;
                self.observe_login_generation(key.generation())?;
            }
            TableId::StateMeta => {
                self.state_meta_count = self
                    .state_meta_count
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?;
            }
            TableId::IntegrityManifest => {
                let manifest = IntegrityManifest::decode(plaintext)?;
                let fields = manifest.tbs();
                if fields.database_instance_id != database_instance_id
                    || record.stored_key().as_bytes() != fields.manifest_sequence.to_be_bytes()
                {
                    return Err(StorageError::StaleState);
                }
                if let Some(previous_sequence) = self.last_manifest_sequence {
                    if fields.manifest_sequence
                        != previous_sequence
                            .checked_add(1)
                            .ok_or(StorageError::Overflow)?
                        || Some(fields.previous_manifest_hash) != self.last_manifest_hash
                    {
                        return Err(StorageError::StaleState);
                    }
                } else {
                    self.first_manifest_sequence = Some(fields.manifest_sequence);
                    self.first_manifest_previous_hash = Some(fields.previous_manifest_hash);
                }
                self.manifest_count = self
                    .manifest_count
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?;
                self.last_manifest_sequence = Some(fields.manifest_sequence);
                self.last_manifest_hash = Some(manifest.manifest_hash());
                self.last_manifest_state_generation = Some(fields.resulting_state_generation);
            }
            TableId::IntegrityCheckpoint => {
                if self.checkpoints.len() == 2 {
                    return Err(StorageError::LimitExceeded);
                }
                let checkpoint = IntegrityCheckpoint::decode(plaintext)?;
                let fields = checkpoint.tbs();
                if fields.database_instance_id != database_instance_id
                    || record.stored_key().as_bytes() != fields.cut_manifest_sequence.to_be_bytes()
                {
                    return Err(StorageError::StaleState);
                }
                self.checkpoints.push(CheckpointFacts {
                    cut_manifest_sequence: fields.cut_manifest_sequence,
                    checkpoint_hash: checkpoint.checkpoint_hash(),
                    previous_checkpoint_hash: fields.previous_checkpoint_hash,
                    cut_manifest_hash: fields.cut_manifest_hash,
                });
            }
            TableId::LoginIndexKeyState => {
                if self.login_key_state.is_some() {
                    return Err(StorageError::StaleState);
                }
                self.login_key_state = Some(LoginIndexKeyState::decode(plaintext)?);
            }
            TableId::StorageConstruction => {
                self.construction_count = self
                    .construction_count
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?;
            }
            TableId::Account
            | TableId::OpaqueRecord
            | TableId::NicknameReservation
            | TableId::SpentInvite
            | TableId::Session
            | TableId::Channel
            | TableId::ChannelName
            | TableId::FederationPeer
            | TableId::FederationOrigin
            | TableId::RequestResult
            | TableId::EdgeOutbox
            | TableId::EdgeProjection
            | TableId::History
            | TableId::Audit
            | TableId::AuditCheckpoint
            | TableId::StorageOperation
            | TableId::Roster
            | TableId::Conversation
            | TableId::KeyPackage => {}
            TableId::ConversationState | TableId::ConversationData | TableId::OneTimeKeyPackage => {
                return Err(StorageError::InvalidEncoding);
            }
        }
        Ok(())
    }

    fn observe_login_generation(&mut self, generation: u32) -> Result<(), StorageError> {
        for entry in &mut self.login_generations {
            match entry {
                Some((known, count)) if *known == generation => {
                    *count = count.checked_add(1).ok_or(StorageError::Overflow)?;
                    return Ok(());
                }
                None => {
                    *entry = Some((generation, 1));
                    return Ok(());
                }
                Some(_) => {}
            }
        }
        Err(StorageError::StaleState)
    }

    fn finish(self, state_meta: &StateMeta) -> Result<(), StorageError> {
        if (
            self.key_check_count,
            self.state_meta_count,
            self.construction_count,
        ) != (1, 1, 0)
        {
            return Err(StorageError::StaleState);
        }
        let login_state = self.login_key_state.ok_or(StorageError::StaleState)?;
        let mut previous_count = 0_u64;
        for (generation, count) in self.login_generations.into_iter().flatten() {
            if generation == login_state.current_generation() {
                continue;
            }
            if login_state
                .previous()
                .is_some_and(|(previous, _)| previous == generation)
            {
                previous_count = count;
            } else {
                return Err(StorageError::StaleState);
            }
        }
        let expected_previous_count = login_state.previous().map_or(0, |(_, count)| count);
        if previous_count != expected_previous_count {
            return Err(StorageError::StaleState);
        }
        let state = state_meta.tbs();
        let expected_manifest_count = state
            .manifest_sequence
            .checked_sub(state.checkpoint_manifest_sequence)
            .ok_or(StorageError::StaleState)?;
        if self.manifest_count != expected_manifest_count {
            return Err(StorageError::StaleState);
        }
        if expected_manifest_count == 0 {
            if self.last_manifest_sequence.is_some() {
                return Err(StorageError::StaleState);
            }
        } else if (
            self.first_manifest_sequence,
            self.last_manifest_sequence,
            self.last_manifest_hash,
            self.last_manifest_state_generation,
        ) != (
            Some(
                state
                    .checkpoint_manifest_sequence
                    .checked_add(1)
                    .ok_or(StorageError::Overflow)?,
            ),
            Some(state.manifest_sequence),
            Some(state.latest_manifest_hash),
            Some(state.state_generation),
        ) {
            return Err(StorageError::StaleState);
        }
        let active = self
            .checkpoints
            .iter()
            .find(|checkpoint| {
                checkpoint.cut_manifest_sequence == state.checkpoint_manifest_sequence
                    && checkpoint.checkpoint_hash == state.checkpoint_hash
            })
            .ok_or(StorageError::StaleState)?;
        let zero = StorageDigest::from_bytes([0_u8; 32]);
        if state.checkpoint_manifest_sequence == 0 {
            if (self.checkpoints.len(), active.previous_checkpoint_hash) != (1, zero) {
                return Err(StorageError::StaleState);
            }
        } else if (
            self.checkpoints.len(),
            self.checkpoints
                .iter()
                .any(|checkpoint| checkpoint.checkpoint_hash == active.previous_checkpoint_hash),
        ) != (2, true)
        {
            return Err(StorageError::StaleState);
        }
        let expected_head = self
            .first_manifest_previous_hash
            .unwrap_or(state.latest_manifest_hash);
        if active.cut_manifest_hash != expected_head {
            return Err(StorageError::StaleState);
        }
        Ok(())
    }
}

/// What one complete backup stream holds: equal receipts mean the same signed bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackupReceipt {
    /// Exact verified stream length.
    pub stream_bytes: u64,
    /// Exact verified numbered-row count.
    pub record_count: u64,
    /// Complete signed stream digest.
    pub stream_digest: StorageDigest,
}

/// Fully streams, decrypts, authenticates, and size-checks one backup.
///
/// Every rule that the daemon applies to a backup it has just written is applied here too, in
/// one call.
pub fn verify_backup<R: Read>(
    input: R,
    source_master_key: &StorageMasterKey,
    source_guard_root: &RollbackGuardRootKey,
    trusted_keys: &[BackupTrustKey],
    maximum_bytes: u64,
) -> Result<VerifiedBackup, StorageError> {
    let mut verifier =
        BackupStreamVerifier::start(input, source_guard_root, trusted_keys, maximum_bytes)?;
    let faults = StorageFaultInjector::disabled();
    while !verifier.step(source_master_key, &faults, usize::MAX, usize::MAX)? {}
    verifier.finish()
}

/// Resumable verification of one backup stream.
///
/// `start` authenticates the magic and the fixed header and requires that
/// the signing key it names is trusted; each `step` verifies a bounded
/// number of record frames in stream order; `finish` binds the trailer's
/// count, digest, signing key and signature to the header and to what was
/// observed and runs the cross-record checks. Between
/// steps the verifier retains only the running digest, the bounded record
/// accumulators and the buffered reader, so the owner thread can service
/// other requests between slices of one post-write pass.
pub(crate) struct BackupStreamVerifier<R: Read> {
    input: BufReader<R>,
    hasher: BackupStreamHasher,
    header: BackupHeader,
    verification: BackupRecordVerification,
    trailer_frame: Option<Vec<u8>>,
}

impl<R: Read> BackupStreamVerifier<R> {
    /// Reads and authenticates the stream prefix up to the first record.
    pub(crate) fn start(
        input: R,
        source_guard_root: &RollbackGuardRootKey,
        trusted_keys: &[BackupTrustKey],
        maximum_bytes: u64,
    ) -> Result<Self, StorageError> {
        if trusted_keys.is_empty() || trusted_keys.len() > MAX_BACKUP_TRUST_KEYS {
            return Err(StorageError::LimitExceeded);
        }
        let mut input = BufReader::new(input);
        let mut hasher = signed_bytes_hasher(maximum_bytes)?;
        let header = read_backup_header(&mut input, &mut hasher, source_guard_root)?;
        require_trusted_signer(&header, trusted_keys)?;
        let verification = BackupRecordVerification::new(&header, source_guard_root)?;
        Ok(Self {
            input,
            hasher,
            header,
            verification,
            trailer_frame: None,
        })
    }

    /// Verifies at most `maximum_records` frames or `maximum_bytes` framed
    /// bytes, whichever comes first, and reports whether the trailer frame
    /// has been reached. Every frame is hashed before it is observed, and the
    /// trailer is the one final frame of exactly the trailer length.
    pub(crate) fn step(
        &mut self,
        source_master_key: &StorageMasterKey,
        faults: &StorageFaultInjector,
        maximum_records: usize,
        maximum_bytes: usize,
    ) -> Result<bool, StorageError> {
        if maximum_records == 0 || maximum_bytes == 0 {
            return Err(StorageError::LimitExceeded);
        }
        if self.trailer_frame.is_some() {
            return Ok(true);
        }
        let mut records = 0_usize;
        let mut bytes = 0_usize;
        loop {
            let (length_bytes, encoded) = read_frame(&mut self.input)?;
            if encoded.len() == BACKUP_TRAILER_BYTES
                && self.input.fill_buf().map_err(io_rejected)?.is_empty()
            {
                self.trailer_frame = Some(encoded);
                return Ok(true);
            }
            faults.check(StorageFaultSite::BackupRecord, StorageFaultBoundary::Before)?;
            self.hasher.update(&length_bytes)?;
            self.hasher.update(&encoded)?;
            self.verification
                .observe(source_master_key, &BackupRecord::decode(&encoded)?)?;
            faults.check(StorageFaultSite::BackupRecord, StorageFaultBoundary::After)?;
            records = records.checked_add(1).ok_or(StorageError::Overflow)?;
            bytes = bytes
                .checked_add(encoded.len())
                .and_then(|bytes| bytes.checked_add(length_bytes.len()))
                .ok_or(StorageError::Overflow)?;
            if records >= maximum_records || bytes >= maximum_bytes {
                return Ok(false);
            }
        }
    }

    /// Binds the trailer to every observed record and returns the
    /// authenticated facts.
    pub(crate) fn finish(self) -> Result<VerifiedBackup, StorageError> {
        let trailer_bytes = self.trailer_frame.ok_or(StorageError::InvalidEncoding)?;
        let stream_bytes = self
            .hasher
            .bytes_seen()
            .checked_add(BACKUP_TRAILER_FRAME_BYTES)
            .ok_or(StorageError::Overflow)?;
        let prefix_digest = self.hasher.finalize();
        let trailer = BackupTrailer::decode(&trailer_bytes)?;
        if trailer.record_count != self.verification.record_count()
            || trailer.stream_digest != prefix_digest
            || trailer.signing_key.fingerprint() != self.header.signing_key()
        {
            return Err(StorageError::AuthenticationFailed);
        }
        verify(
            &trailer.signing_key,
            SignatureDomain::BackupSignature,
            trailer.stream_digest.as_bytes(),
            &trailer.signature,
        )?;
        let (logical_database_bytes, state_meta) = self.verification.finish(stream_bytes)?;
        Ok(VerifiedBackup {
            header: self.header,
            receipt: BackupReceipt {
                stream_bytes,
                record_count: trailer.record_count,
                stream_digest: trailer.stream_digest,
            },
            logical_database_bytes,
            state_meta,
        })
    }
}

fn read_backup_header<R: Read>(
    input: &mut R,
    hasher: &mut BackupStreamHasher,
    source_guard_root: &RollbackGuardRootKey,
) -> Result<BackupHeader, StorageError> {
    if &read_exact_hashed::<21, _>(input, hasher)? != BACKUP_MAGIC {
        return Err(StorageError::InvalidEncoding);
    }
    let header_length = u32::from_be_bytes(read_exact_hashed::<4, _>(input, hasher)?);
    if usize::try_from(header_length).map_err(|_| StorageError::Overflow)? != BACKUP_HEADER_BYTES {
        return Err(StorageError::InvalidEncoding);
    }
    BackupHeader::decode(
        &read_vector_hashed(input, hasher, BACKUP_HEADER_BYTES)?,
        source_guard_root,
    )
}

/// Reads one length-prefixed frame without hashing it; the caller decides
/// whether it is a record or the trailer.
fn read_frame<R: Read>(input: &mut BufReader<R>) -> Result<([u8; 4], Vec<u8>), StorageError> {
    let mut length_bytes = [0_u8; 4];
    input.read_exact(&mut length_bytes).map_err(io_rejected)?;
    let length =
        usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| StorageError::Overflow)?;
    if length == 0 || length > MAX_BACKUP_RECORD_BYTES {
        return Err(StorageError::LimitExceeded);
    }
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(length)
        .map_err(|_| StorageError::AllocationFailed)?;
    encoded.resize(length, 0);
    input.read_exact(&mut encoded).map_err(io_rejected)?;
    Ok((length_bytes, encoded))
}

/// Requires exactly one retained key whose fingerprint the header names and
/// whose interval admits the header's claimed creation time. The header is
/// authenticated by that key afterwards, so the claimed time is trusted
/// exactly as far as the key is: a backdated header signed by a compromised
/// key inside a still-retained interval is accepted by this policy.
fn require_trusted_signer(
    header: &BackupHeader,
    trusted_keys: &[BackupTrustKey],
) -> Result<(), StorageError> {
    let matches = trusted_keys
        .iter()
        .filter(|entry| entry.accepts(&header.signing_key(), header.created_at()))
        .count();
    if matches == 1 {
        Ok(())
    } else {
        Err(StorageError::AuthenticationFailed)
    }
}

/// Per-record verification state shared by the source-side accounting pass
/// and the post-write stream pass.
///
/// It owns copies of the boundary facts it binds records to (the source
/// header, the reservation counters, the integrity keys and the database
/// binding) rather than borrowing the header, so one instance can live
/// across owner-thread slices. Every record is decrypted under the caller's
/// master key, checked against the closed schema, fed to the singleton,
/// chain, checkpoint and history accumulators, and charged to the logical
/// counter; `finish` binds those accumulators and the exact stream length to
/// the authenticated StateMeta row.
pub(crate) struct BackupRecordVerification {
    history_inventory: crate::history_records::HistoryInventory,
    source_header: DatabaseHeader,
    reservation: crate::NonceReservationTbs,
    binding: DatabaseBinding,
    integrity_keys: StorageIntegrityKeys,
    record_count: u64,
    logical_database_bytes: u64,
    previous: Option<(TableId, Vec<u8>)>,
    state_meta: Option<StateMeta>,
    key_check_seen: bool,
    reconstruction: BackupReconstruction,
}

impl BackupRecordVerification {
    pub(crate) fn new(
        header: &BackupHeader,
        source_guard_root: &RollbackGuardRootKey,
    ) -> Result<Self, StorageError> {
        let source_header = *header.source_header();
        let integrity_keys = derive_storage_integrity_keys(
            source_guard_root,
            StorageIntegrityContext::new(
                source_header.tbs().network_id,
                source_header.tbs().server_id,
                source_header.tbs().database_instance_id,
            ),
        )?;
        Ok(Self {
            history_inventory: crate::history_records::HistoryInventory::default(),
            source_header,
            reservation: *header.source_nonce_reservation().tbs(),
            binding: database_binding(&source_header),
            integrity_keys,
            record_count: 0,
            logical_database_bytes: meta_logical_bytes()?,
            previous: None,
            state_meta: None,
            key_check_seen: false,
            reconstruction: BackupReconstruction::new(),
        })
    }

    /// Returns the number of records observed so far.
    pub(crate) const fn record_count(&self) -> u64 {
        self.record_count
    }

    /// Observes one record in canonical order and returns its authenticated
    /// plaintext for the caller's own per-record checks.
    pub(crate) fn observe(
        &mut self,
        source_master_key: &StorageMasterKey,
        record: &BackupRecord,
    ) -> Result<OpenedStoragePlaintext, StorageError> {
        let identity = (record.table(), record.stored_key().as_bytes());
        if self
            .previous
            .as_ref()
            .is_some_and(|(table, key)| (*table, key.as_slice()) >= identity)
        {
            return Err(StorageError::InvalidEncoding);
        }
        let sealed = SealedRecord::decode(record.sealed_record())?;
        let source_generation = self.source_header.tbs().storage_key_generation;
        if sealed.key_generation() != source_generation {
            return Err(StorageError::AuthenticationFailed);
        }
        let plaintext = sealed.open(
            source_master_key,
            self.binding,
            record.table(),
            record.record_schema(),
            source_generation,
            record.stored_key(),
        )?;
        let exposed = plaintext.expose_for_storage_codec();
        crate::validate_record_plaintext(
            record.table(),
            record.stored_key(),
            record.record_schema(),
            exposed,
        )?;
        self.reconstruction.observe(
            record,
            exposed,
            self.source_header.tbs().database_instance_id,
        )?;
        self.history_inventory.observe(
            record.table(),
            record.stored_key(),
            record.sealed_record().len(),
            exposed,
        )?;
        self.observe_key_check(record, &sealed, exposed)?;
        self.observe_state_meta(record, &sealed, exposed)?;
        self.logical_database_bytes = self
            .logical_database_bytes
            .checked_add(logical_record_charge(
                record.stored_key().as_bytes().len(),
                record.sealed_record().len(),
            )?)
            .ok_or(StorageError::Overflow)?;
        self.record_count = self
            .record_count
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        self.previous = Some((record.table(), record.stored_key().as_bytes().to_vec()));
        Ok(plaintext)
    }

    fn observe_key_check(
        &mut self,
        record: &BackupRecord,
        sealed: &SealedRecord<'_>,
        plaintext: &[u8],
    ) -> Result<(), StorageError> {
        if record.table() != TableId::KeyCheck || record.stored_key().as_bytes() != KEY_CHECK_KEY {
            return Ok(());
        }
        if (self.key_check_seen, sealed.record_id()?, plaintext)
            != (
                false,
                self.source_header.key_check_object_id(),
                self.source_header.tbs().key_check_plaintext()?.as_bytes(),
            )
        {
            return Err(StorageError::AuthenticationFailed);
        }
        self.key_check_seen = true;
        Ok(())
    }

    fn observe_state_meta(
        &mut self,
        record: &BackupRecord,
        sealed: &SealedRecord<'_>,
        plaintext: &[u8],
    ) -> Result<(), StorageError> {
        if record.table() != TableId::StateMeta || record.stored_key().as_bytes() != STATE_META_KEY
        {
            return Ok(());
        }
        if (self.state_meta.is_some(), sealed.record_id()?)
            != (false, self.reservation.state_meta_record_id)
        {
            return Err(StorageError::StaleState);
        }
        self.state_meta = Some(StateMeta::decode_and_verify(
            plaintext,
            self.source_header.complete_hash()?,
            &self.integrity_keys,
        )?);
        Ok(())
    }

    /// Binds the accumulators to the authenticated StateMeta row and the
    /// exact stream length.
    pub(crate) fn finish(self, stream_bytes: u64) -> Result<(u64, StateMeta), StorageError> {
        let state_meta = self.state_meta.ok_or(StorageError::InvalidEncoding)?;
        let reservation = self.reservation;
        if !self.key_check_seen
            || state_meta.tbs().logical_database_bytes != self.logical_database_bytes
            || state_meta.tbs().backup_stream_bytes != stream_bytes
            || state_meta.tbs().storage_commit_sequence != reservation.storage_commit_sequence
        {
            return Err(StorageError::StaleState);
        }
        self.history_inventory.finish()?;
        self.reconstruction.finish(&state_meta)?;
        Ok((self.logical_database_bytes, state_meta))
    }
}

/// Computes the exact complete stream length from canonical numbered rows.
pub fn backup_stream_bytes<'a>(
    records: impl IntoIterator<Item = (&'a StoredKey, usize)>,
) -> Result<u64, StorageError> {
    let mut bytes = BACKUP_FIXED_STREAM_BYTES;
    for (key, sealed_bytes) in records {
        bytes = bytes
            .checked_add(backup_record_charge(key.as_bytes().len(), sealed_bytes)?)
            .ok_or(StorageError::Overflow)?;
    }
    Ok(bytes)
}

/// Exact stream bytes one numbered record adds: its logical charge plus the frame overhead.
pub(crate) fn backup_record_charge(
    key_bytes: usize,
    sealed_bytes: usize,
) -> Result<u64, StorageError> {
    let logical = logical_record_charge(key_bytes, sealed_bytes)?;
    logical
        .checked_add(BACKUP_RECORD_OVERHEAD_BYTES)
        .ok_or(StorageError::Overflow)
}

fn meta_logical_bytes() -> Result<u64, StorageError> {
    crate::logical_meta_charge(
        crate::redb_store::HEADER_META_KEY.len(),
        DATABASE_HEADER_BYTES,
    )?
    .checked_add(crate::logical_meta_charge(
        crate::redb_store::RESERVATION_META_KEY.len(),
        NONCE_RESERVATION_BYTES,
    )?)
    .ok_or(StorageError::Overflow)
}

/// Digest over the bytes before the trailer. It refuses the first byte that would leave
/// no room for the trailer in a stream of `maximum_bytes`.
fn signed_bytes_hasher(maximum_bytes: u64) -> Result<BackupStreamHasher, StorageError> {
    if maximum_bytes < BACKUP_FIXED_STREAM_BYTES {
        return Err(StorageError::LimitExceeded);
    }
    let signed_bytes = maximum_bytes
        .checked_sub(BACKUP_TRAILER_FRAME_BYTES)
        .ok_or(StorageError::Overflow)?;
    Ok(BackupStreamHasher::new(signed_bytes)?)
}

fn write_hashed<W: Write>(
    output: &mut W,
    hasher: &mut BackupStreamHasher,
    bytes: &[u8],
) -> Result<(), StorageError> {
    hasher.update(bytes)?;
    output.write_all(bytes).map_err(io_rejected)
}

fn read_exact_hashed<const N: usize, R: Read>(
    input: &mut R,
    hasher: &mut BackupStreamHasher,
) -> Result<[u8; N], StorageError> {
    let mut bytes = [0_u8; N];
    input.read_exact(&mut bytes).map_err(io_rejected)?;
    hasher.update(&bytes)?;
    Ok(bytes)
}

fn read_vector_hashed<R: Read>(
    input: &mut R,
    hasher: &mut BackupStreamHasher,
    length: usize,
) -> Result<Vec<u8>, StorageError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| StorageError::AllocationFailed)?;
    bytes.resize(length, 0);
    input.read_exact(&mut bytes).map_err(io_rejected)?;
    hasher.update(&bytes)?;
    Ok(bytes)
}

fn io_rejected(error: std::io::Error) -> StorageError {
    crate::filesystem_rejected(error)
}

fn database_binding(header: &DatabaseHeader) -> DatabaseBinding {
    DatabaseBinding::new(
        header.tbs().network_id,
        header.tbs().server_id,
        header.tbs().server_incarnation,
        header.tbs().database_instance_id,
    )
}

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::{
        LoginIndexKey, RollbackGuardRootKey, StorageIntegrityContext, derive_storage_integrity_keys,
    };
    use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

    use super::*;
    use crate::{
        DatabaseHeaderTbs, IntegrityCheckpointTbs, IntegrityManifestTbs, IntegrityRecordMutation,
        IntegrityRecordVersion, NonceReservationTbs, RollbackGuardTbs, StateMetaTbs,
        StorageSealContext,
    };

    const ZERO: StorageDigest = StorageDigest::from_bytes([0; 32]);

    fn state_meta(
        manifest_sequence: u64,
        checkpoint_manifest_sequence: u64,
        latest_manifest_hash: StorageDigest,
        checkpoint_hash: StorageDigest,
    ) -> Result<StateMeta, StorageError> {
        let network = NetworkId::from_bytes([1; 32]);
        let server = ServerId::from_bytes([2; 16]);
        let database = DatabaseId::from_bytes([3; 16]);
        let keys = derive_storage_integrity_keys(
            &RollbackGuardRootKey::from_bytes([4; 32]),
            StorageIntegrityContext::new(network, server, database),
        )?;
        StateMeta::authenticate(
            StateMetaTbs {
                storage_commit_sequence: manifest_sequence,
                manifest_sequence,
                state_generation: manifest_sequence,
                logical_database_bytes: 1,
                bulk_database_bytes: 0,
                backup_stream_bytes: 1,
                checkpoint_manifest_sequence,
                latest_manifest_hash,
                checkpoint_hash,
            },
            StorageDigest::from_bytes([5; 32]),
            &keys,
        )
    }

    fn valid_reconstruction(
        checkpoint_hash: StorageDigest,
    ) -> Result<BackupReconstruction, StorageError> {
        let network = NetworkId::from_bytes([1; 32]);
        let login_key = LoginIndexKey::from_bytes([6; 32]);
        Ok(BackupReconstruction {
            key_check_count: 1,
            state_meta_count: 1,
            login_key_state: Some(LoginIndexKeyState::stable(1, login_key.key_id(network))?),
            login_generations: [None, None],
            construction_count: 0,
            manifest_count: 0,
            first_manifest_sequence: None,
            first_manifest_previous_hash: None,
            last_manifest_sequence: None,
            last_manifest_hash: None,
            last_manifest_state_generation: None,
            checkpoints: vec![CheckpointFacts {
                cut_manifest_sequence: 0,
                checkpoint_hash,
                previous_checkpoint_hash: ZERO,
                cut_manifest_hash: ZERO,
            }],
        })
    }

    fn reconstruction_record(table: TableId, key: Vec<u8>) -> Result<BackupRecord, StorageError> {
        Ok(BackupRecord {
            table,
            stored_key: StoredKey::new(key)?,
            record_schema: 1,
            sealed_record: Vec::new(),
        })
    }

    fn manifest(
        database: DatabaseId,
        sequence: u64,
        previous_hash: StorageDigest,
    ) -> Result<IntegrityManifest, StorageError> {
        let mutation = IntegrityRecordMutation::new(
            TableId::Account,
            StoredKey::new(vec![u8::try_from(sequence).unwrap_or(0)])?,
            IntegrityRecordVersion::Absent,
            IntegrityRecordVersion::Present {
                record_schema: 1,
                sealed_record_id: StorageDigest::from_bytes([31; 32]),
            },
        )?;
        IntegrityManifest::new(IntegrityManifestTbs::new(
            database,
            sequence,
            sequence,
            sequence.saturating_sub(1),
            sequence,
            previous_hash,
            vec![mutation],
        )?)
    }

    fn checkpoint(
        database: DatabaseId,
        cut_sequence: u64,
        previous_hash: StorageDigest,
    ) -> Result<IntegrityCheckpoint, StorageError> {
        IntegrityCheckpoint::new(IntegrityCheckpointTbs {
            database_instance_id: database,
            cut_storage_commit_sequence: cut_sequence,
            cut_manifest_sequence: cut_sequence,
            cut_state_generation: cut_sequence,
            cut_manifest_hash: ZERO,
            tracked_record_count: 0,
            tracked_state_digest: ZERO,
            previous_checkpoint_hash: previous_hash,
            installation_storage_commit_sequence: cut_sequence.saturating_add(1),
            installation_manifest_sequence: cut_sequence,
        })
    }

    fn backup_boundary() -> Result<
        (
            BackupHeader,
            StorageMasterKey,
            RollbackGuardRootKey,
            SigningKey,
        ),
        StorageError,
    > {
        let network = NetworkId::from_bytes([61; 32]);
        let server = ServerId::from_bytes([62; 16]);
        let incarnation = ServerIncarnation::from_bytes([63; 16]);
        let database = DatabaseId::from_bytes([64; 16]);
        let header = DatabaseHeader::new(
            DatabaseHeaderTbs::new(
                network,
                server,
                incarnation,
                database,
                1,
                crate::SCHEMA_GENERATION,
                RecoveryEpoch::from_bytes([65; 16]),
            )?,
            StorageDigest::from_bytes([66; 32]),
        );
        let guard_root = RollbackGuardRootKey::from_bytes([67; 32]);
        let integrity_keys = derive_storage_integrity_keys(
            &guard_root,
            StorageIntegrityContext::new(network, server, database),
        )?;
        let state_meta_record_id = StorageDigest::from_bytes([68; 32]);
        let reservation = NonceReservationState::authenticate(
            NonceReservationTbs {
                database_instance_id: database,
                nonces_reserved: 0,
                storage_commit_sequence: 0,
                database_header_hash: header.complete_hash()?,
                state_meta_record_id,
                previous_guard_hash: ZERO,
            },
            &integrity_keys,
        )?;
        let guard = RollbackGuard::authenticate(
            RollbackGuardTbs::new(&header, &reservation)?,
            &integrity_keys,
        )?;
        let signing_key = SigningKey::from_seed(&[69; 64]);
        let backup_header = BackupHeader::new(
            header,
            reservation,
            guard,
            123,
            [70; 16],
            signing_key.public_key().fingerprint(),
        )?;
        Ok((
            backup_header,
            StorageMasterKey::from_bytes([71; 32]),
            guard_root,
            signing_key,
        ))
    }

    fn complete_verification(
        header: &BackupHeader,
        guard_root: &RollbackGuardRootKey,
        stream_bytes: u64,
    ) -> Result<BackupRecordVerification, StorageError> {
        let mut verification = BackupRecordVerification::new(header, guard_root)?;
        let source = header.source_header();
        let keys = derive_storage_integrity_keys(
            guard_root,
            StorageIntegrityContext::new(
                source.tbs().network_id,
                source.tbs().server_id,
                source.tbs().database_instance_id,
            ),
        )?;
        verification.key_check_seen = true;
        verification.state_meta = Some(StateMeta::authenticate(
            StateMetaTbs {
                storage_commit_sequence: 0,
                manifest_sequence: 0,
                state_generation: 0,
                logical_database_bytes: verification.logical_database_bytes,
                bulk_database_bytes: 0,
                backup_stream_bytes: stream_bytes,
                checkpoint_manifest_sequence: 0,
                latest_manifest_hash: ZERO,
                checkpoint_hash: ZERO,
            },
            source.complete_hash()?,
            &keys,
        )?);
        Ok(verification)
    }

    #[test]
    fn reconstruction_rejects_each_singleton_login_and_genesis_mismatch() -> Result<(), StorageError>
    {
        let checkpoint_hash = StorageDigest::from_bytes([7; 32]);
        let state = state_meta(0, 0, ZERO, checkpoint_hash)?;
        valid_reconstruction(checkpoint_hash)?.finish(&state)?;

        let mut missing_key_check = valid_reconstruction(checkpoint_hash)?;
        missing_key_check.key_check_count = 0;
        assert_eq!(
            missing_key_check.finish(&state),
            Err(StorageError::StaleState)
        );

        let mut missing_state = valid_reconstruction(checkpoint_hash)?;
        missing_state.state_meta_count = 0;
        assert_eq!(missing_state.finish(&state), Err(StorageError::StaleState));

        let mut construction = valid_reconstruction(checkpoint_hash)?;
        construction.construction_count = 1;
        assert_eq!(construction.finish(&state), Err(StorageError::StaleState));

        let mut missing_login_state = valid_reconstruction(checkpoint_hash)?;
        missing_login_state.login_key_state = None;
        assert_eq!(
            missing_login_state.finish(&state),
            Err(StorageError::StaleState)
        );

        let mut unknown_login_generation = valid_reconstruction(checkpoint_hash)?;
        unknown_login_generation.login_generations[0] = Some((2, 1));
        assert_eq!(
            unknown_login_generation.finish(&state),
            Err(StorageError::StaleState)
        );

        let mut unexpected_checkpoint = valid_reconstruction(checkpoint_hash)?;
        unexpected_checkpoint.checkpoints.push(CheckpointFacts {
            cut_manifest_sequence: 1,
            checkpoint_hash: StorageDigest::from_bytes([8; 32]),
            previous_checkpoint_hash: checkpoint_hash,
            cut_manifest_hash: ZERO,
        });
        assert_eq!(
            unexpected_checkpoint.finish(&state),
            Err(StorageError::StaleState)
        );

        let mut wrong_genesis_predecessor = valid_reconstruction(checkpoint_hash)?;
        wrong_genesis_predecessor
            .checkpoints
            .first_mut()
            .ok_or(StorageError::StaleState)?
            .previous_checkpoint_hash = StorageDigest::from_bytes([9; 32]);
        assert_eq!(
            wrong_genesis_predecessor.finish(&state),
            Err(StorageError::StaleState)
        );

        let mut wrong_cut_hash = valid_reconstruction(checkpoint_hash)?;
        wrong_cut_hash
            .checkpoints
            .first_mut()
            .ok_or(StorageError::StaleState)?
            .cut_manifest_hash = StorageDigest::from_bytes([10; 32]);
        assert_eq!(wrong_cut_hash.finish(&state), Err(StorageError::StaleState));
        Ok(())
    }

    #[test]
    fn reconstruction_rejects_each_manifest_and_checkpoint_chain_mismatch()
    -> Result<(), StorageError> {
        let checkpoint_hash = StorageDigest::from_bytes([11; 32]);
        let manifest_hash = StorageDigest::from_bytes([12; 32]);
        let state = state_meta(1, 0, manifest_hash, checkpoint_hash)?;

        let wrong_count = valid_reconstruction(checkpoint_hash)?;
        assert_eq!(wrong_count.finish(&state), Err(StorageError::StaleState));

        let complete = || -> Result<BackupReconstruction, StorageError> {
            let mut reconstruction = valid_reconstruction(checkpoint_hash)?;
            reconstruction.manifest_count = 1;
            reconstruction.first_manifest_sequence = Some(1);
            reconstruction.first_manifest_previous_hash = Some(ZERO);
            reconstruction.last_manifest_sequence = Some(1);
            reconstruction.last_manifest_hash = Some(manifest_hash);
            reconstruction.last_manifest_state_generation = Some(1);
            Ok(reconstruction)
        };
        complete()?.finish(&state)?;

        for changed in 0..4 {
            let mut reconstruction = complete()?;
            match changed {
                0 => reconstruction.first_manifest_sequence = Some(2),
                1 => reconstruction.last_manifest_sequence = Some(2),
                2 => reconstruction.last_manifest_hash = Some(ZERO),
                _ => reconstruction.last_manifest_state_generation = Some(2),
            }
            assert_eq!(reconstruction.finish(&state), Err(StorageError::StaleState));
        }

        let cut_hash = StorageDigest::from_bytes([13; 32]);
        let active_hash = StorageDigest::from_bytes([14; 32]);
        let predecessor_hash = StorageDigest::from_bytes([15; 32]);
        let checkpoint_state = state_meta(1, 1, cut_hash, active_hash)?;
        let mut checkpointed = valid_reconstruction(active_hash)?;
        checkpointed.checkpoints = vec![
            CheckpointFacts {
                cut_manifest_sequence: 0,
                checkpoint_hash: predecessor_hash,
                previous_checkpoint_hash: ZERO,
                cut_manifest_hash: ZERO,
            },
            CheckpointFacts {
                cut_manifest_sequence: 1,
                checkpoint_hash: active_hash,
                previous_checkpoint_hash: predecessor_hash,
                cut_manifest_hash: cut_hash,
            },
        ];
        let mut unknown_active = valid_reconstruction(active_hash)?;
        unknown_active.checkpoints = checkpointed.checkpoints.clone();
        unknown_active
            .checkpoints
            .get_mut(1)
            .ok_or(StorageError::StaleState)?
            .checkpoint_hash = ZERO;
        checkpointed.finish(&checkpoint_state)?;

        let mut missing_predecessor = valid_reconstruction(active_hash)?;
        missing_predecessor.checkpoints = vec![CheckpointFacts {
            cut_manifest_sequence: 1,
            checkpoint_hash: active_hash,
            previous_checkpoint_hash: predecessor_hash,
            cut_manifest_hash: cut_hash,
        }];
        assert_eq!(
            missing_predecessor.finish(&checkpoint_state),
            Err(StorageError::StaleState)
        );

        assert_eq!(
            unknown_active.finish(&checkpoint_state),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn login_generation_accumulator_accepts_two_generations_only() {
        let mut reconstruction = BackupReconstruction::new();
        assert_eq!(reconstruction.observe_login_generation(1), Ok(()));
        assert_eq!(reconstruction.observe_login_generation(1), Ok(()));
        assert_eq!(reconstruction.observe_login_generation(2), Ok(()));
        assert_eq!(
            reconstruction.observe_login_generation(3),
            Err(StorageError::StaleState)
        );
        assert_eq!(
            reconstruction.login_generations,
            [Some((1, 2)), Some((2, 1))]
        );
    }

    #[test]
    fn reconstruction_observe_authenticates_singletons_manifests_and_checkpoints()
    -> Result<(), StorageError> {
        let database = DatabaseId::from_bytes([41; 16]);
        let other_database = DatabaseId::from_bytes([42; 16]);

        let mut reconstruction = BackupReconstruction::new();
        reconstruction.observe(
            &reconstruction_record(TableId::KeyCheck, KEY_CHECK_KEY.to_vec())?,
            &[],
            database,
        )?;
        reconstruction.observe(
            &reconstruction_record(TableId::StateMeta, STATE_META_KEY.to_vec())?,
            &[],
            database,
        )?;
        assert_eq!(
            (
                reconstruction.key_check_count,
                reconstruction.state_meta_count
            ),
            (1, 1)
        );
        reconstruction.key_check_count = u8::MAX;
        assert_eq!(
            reconstruction.observe(
                &reconstruction_record(TableId::KeyCheck, KEY_CHECK_KEY.to_vec())?,
                &[],
                database,
            ),
            Err(StorageError::Overflow)
        );
        reconstruction.state_meta_count = u8::MAX;
        assert_eq!(
            reconstruction.observe(
                &reconstruction_record(TableId::StateMeta, STATE_META_KEY.to_vec())?,
                &[],
                database,
            ),
            Err(StorageError::Overflow)
        );

        let login_key = LoginIndexKey::from_bytes([43; 32]);
        let key_state =
            LoginIndexKeyState::stable(1, login_key.key_id(NetworkId::from_bytes([44; 32])))?
                .encode()?;
        let key_state_record = reconstruction_record(
            TableId::LoginIndexKeyState,
            crate::LOGIN_INDEX_KEY_STATE_KEY.to_vec(),
        )?;
        let mut reconstruction = BackupReconstruction::new();
        reconstruction.observe(&key_state_record, &key_state, database)?;
        assert_eq!(
            reconstruction.observe(&key_state_record, &key_state, database),
            Err(StorageError::StaleState)
        );

        let first = manifest(database, 1, ZERO)?;
        let second = manifest(database, 2, first.manifest_hash())?;
        let first_record =
            reconstruction_record(TableId::IntegrityManifest, 1_u64.to_be_bytes().to_vec())?;
        let second_record =
            reconstruction_record(TableId::IntegrityManifest, 2_u64.to_be_bytes().to_vec())?;
        let mut reconstruction = BackupReconstruction::new();
        reconstruction.observe(&first_record, &first.encode()?, database)?;
        reconstruction.observe(&second_record, &second.encode()?, database)?;
        assert_eq!(reconstruction.manifest_count, 2);

        let wrong_database = manifest(other_database, 1, ZERO)?;
        assert_eq!(
            BackupReconstruction::new()
                .observe(&first_record, &wrong_database.encode()?, database,),
            Err(StorageError::StaleState)
        );
        assert_eq!(
            BackupReconstruction::new().observe(&second_record, &first.encode()?, database,),
            Err(StorageError::StaleState)
        );

        let mut gap = BackupReconstruction::new();
        gap.observe(&first_record, &first.encode()?, database)?;
        let third = manifest(database, 3, first.manifest_hash())?;
        let third_record =
            reconstruction_record(TableId::IntegrityManifest, 3_u64.to_be_bytes().to_vec())?;
        assert_eq!(
            gap.observe(&third_record, &third.encode()?, database),
            Err(StorageError::StaleState)
        );
        let mut wrong_hash = BackupReconstruction::new();
        wrong_hash.observe(&first_record, &first.encode()?, database)?;
        let second_wrong_hash = manifest(database, 2, ZERO)?;
        assert_eq!(
            wrong_hash.observe(&second_record, &second_wrong_hash.encode()?, database),
            Err(StorageError::StaleState)
        );
        let mut sequence_overflow = BackupReconstruction::new();
        sequence_overflow.last_manifest_sequence = Some(u64::MAX);
        assert_eq!(
            sequence_overflow.observe(&first_record, &first.encode()?, database),
            Err(StorageError::Overflow)
        );
        let mut count_overflow = BackupReconstruction::new();
        count_overflow.manifest_count = u64::MAX;
        assert_eq!(
            count_overflow.observe(&first_record, &first.encode()?, database),
            Err(StorageError::Overflow)
        );

        let first_checkpoint = checkpoint(database, 0, ZERO)?;
        let checkpoint_record =
            reconstruction_record(TableId::IntegrityCheckpoint, 0_u64.to_be_bytes().to_vec())?;
        let mut reconstruction = BackupReconstruction::new();
        reconstruction.observe(&checkpoint_record, &first_checkpoint.encode()?, database)?;
        reconstruction.observe(
            &reconstruction_record(TableId::IntegrityCheckpoint, 1_u64.to_be_bytes().to_vec())?,
            &checkpoint(database, 1, first_checkpoint.checkpoint_hash())?.encode()?,
            database,
        )?;
        assert_eq!(
            reconstruction.observe(
                &reconstruction_record(
                    TableId::IntegrityCheckpoint,
                    2_u64.to_be_bytes().to_vec(),
                )?,
                &checkpoint(database, 2, first_checkpoint.checkpoint_hash())?.encode()?,
                database,
            ),
            Err(StorageError::LimitExceeded)
        );
        assert_eq!(
            BackupReconstruction::new().observe(
                &checkpoint_record,
                &checkpoint(other_database, 0, ZERO)?.encode()?,
                database,
            ),
            Err(StorageError::StaleState)
        );
        assert_eq!(
            BackupReconstruction::new().observe(
                &reconstruction_record(
                    TableId::IntegrityCheckpoint,
                    1_u64.to_be_bytes().to_vec(),
                )?,
                &first_checkpoint.encode()?,
                database,
            ),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn fixed_backup_codecs_and_trust_validity_reject_each_boundary() -> Result<(), StorageError> {
        let guard_root = RollbackGuardRootKey::from_bytes([51; 32]);
        assert_eq!(
            BackupHeader::decode(&[], &guard_root).map(|_| ()),
            Err(StorageError::InvalidEncoding)
        );
        let mut wrong_version = vec![0; BACKUP_HEADER_BYTES];
        wrong_version
            .get_mut(..2)
            .ok_or(StorageError::InvalidEncoding)?
            .copy_from_slice(&2_u16.to_be_bytes());
        assert_eq!(
            BackupHeader::decode(&wrong_version, &guard_root).map(|_| ()),
            Err(StorageError::UnsupportedVersion)
        );
        for length in [0, BACKUP_TRAILER_BYTES - 1, BACKUP_TRAILER_BYTES + 1] {
            assert_eq!(
                BackupTrailer::decode(&vec![0; length]).map(|_| ()),
                Err(StorageError::InvalidEncoding)
            );
        }
        assert_eq!(
            BackupRecord::decode(&vec![0; MAX_BACKUP_RECORD_BYTES + 1]).map(|_| ()),
            Err(StorageError::LimitExceeded)
        );

        let trust = BackupTrustKey::new([52; 32], 10, 20)?;
        assert!(!trust.accepts(&[52; 32], 9));
        assert!(trust.accepts(&[52; 32], 10));
        assert!(trust.accepts(&[52; 32], 19));
        assert!(!trust.accepts(&[52; 32], 20));
        assert!(!trust.accepts(&[53; 32], 10));
        for not_after in [19, 20] {
            assert_eq!(
                BackupTrustKey::new([52; 32], 20, not_after),
                Err(StorageError::InvalidEncoding)
            );
        }
        Ok(())
    }

    /// Rewrites the trailer of a finished stream.
    fn with_trailer(
        stream: &[u8],
        change: impl FnOnce(&mut BackupTrailer) -> Result<(), StorageError>,
    ) -> Result<Vec<u8>, StorageError> {
        let start = stream
            .len()
            .checked_sub(BACKUP_TRAILER_BYTES)
            .ok_or(StorageError::InvalidEncoding)?;
        let (prefix, trailer) = stream
            .split_at_checked(start)
            .ok_or(StorageError::InvalidEncoding)?;
        let mut trailer = BackupTrailer::decode(trailer)?;
        change(&mut trailer)?;
        let mut changed = prefix.to_vec();
        changed.extend_from_slice(&trailer.encode()?);
        Ok(changed)
    }

    /// A stream without records passes the signature check and is refused after it for
    /// the missing StateMeta row, which tells the two refusals apart.
    #[test]
    fn the_trailer_must_be_signed_by_the_key_the_header_names() -> Result<(), StorageError> {
        let (header, master_key, guard_root, signing_key) = backup_boundary()?;
        let trust = BackupTrustKey::new(header.signing_key(), 0, u64::MAX)?;
        let verify_stream = |stream: Vec<u8>| {
            verify_backup(
                std::io::Cursor::new(stream),
                &master_key,
                &guard_root,
                &[trust],
                BACKUP_FIXED_STREAM_BYTES,
            )
            .map(|_| ())
        };
        let (stream, _) =
            BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?
                .finish(&signing_key)?;
        assert_eq!(
            verify_stream(stream.clone()),
            Err(StorageError::InvalidEncoding)
        );

        let other = SigningKey::from_seed(&[74; 64]);
        assert_eq!(
            BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?
                .finish(&other)
                .map(|_| ()),
            Err(StorageError::AuthenticationFailed)
        );
        // A complete signature by a key that the header does not name.
        let foreign = with_trailer(&stream, |trailer| {
            trailer.signature = sign(
                &other,
                SignatureDomain::BackupSignature,
                trailer.stream_digest.as_bytes(),
            )?;
            trailer.signing_key = other.public_key();
            Ok(())
        })?;
        assert_eq!(
            verify_stream(foreign),
            Err(StorageError::AuthenticationFailed)
        );
        // The named key with a signature it made for another purpose.
        let wrong_purpose = with_trailer(&stream, |trailer| {
            trailer.signature = sign(
                &signing_key,
                SignatureDomain::AdminAuditCheckpoint,
                trailer.stream_digest.as_bytes(),
            )?;
            Ok(())
        })?;
        assert_eq!(
            verify_stream(wrong_purpose),
            Err(StorageError::AuthenticationFailed)
        );
        let wrong_count = with_trailer(&stream, |trailer| {
            trailer.record_count = 1;
            Ok(())
        })?;
        assert_eq!(
            verify_stream(wrong_count),
            Err(StorageError::AuthenticationFailed)
        );
        Ok(())
    }

    /// Repeating a backup of the same rows gives the same receipt and another signature.
    #[test]
    fn repeating_a_backup_gives_the_same_receipt_and_another_signature() -> Result<(), StorageError>
    {
        let (header, _, _, signing_key) = backup_boundary()?;
        let write = || {
            BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?
                .finish(&signing_key)
        };
        let (first, first_receipt) = write()?;
        let (second, second_receipt) = write()?;
        assert_eq!(first_receipt, second_receipt);
        assert_eq!(first_receipt.stream_bytes, BACKUP_FIXED_STREAM_BYTES);
        assert_eq!(
            u64::try_from(first.len()).map_err(|_| StorageError::Overflow)?,
            BACKUP_FIXED_STREAM_BYTES
        );
        let signature_start = first.len() - SIGNATURE_BYTES;
        assert_eq!(first.get(..signature_start), second.get(..signature_start));
        assert_ne!(first, second);
        Ok(())
    }

    /// Documents the current-format policy, not compromise resistance: the
    /// validity interval constrains only the signed, claimed creation time.
    /// A header claiming a time inside a retained key's interval selects that
    /// key even when the interval ended long before any signature over the
    /// header could have been made, while each boundary, an unknown key, a
    /// mismatched key, and a tampered stream are refused. The complete
    /// backdated restore case runs against a real database in the
    /// integration tests.
    #[test]
    fn a_backdated_backup_inside_a_retained_interval_is_accepted_by_current_policy()
    -> Result<(), StorageError> {
        let (header, master_key, guard_root, signing_key) = backup_boundary()?;
        // The fixture header claims creation at Unix second 123 (1970); any
        // real signature over it was necessarily made after that interval.
        assert_eq!(header.created_at(), 123);
        let fingerprint = signing_key.public_key().fingerprint();
        let admits = |fingerprint, not_before, not_after| {
            require_trusted_signer(
                &header,
                &[BackupTrustKey::new(fingerprint, not_before, not_after)?],
            )
        };

        // Retained interval that admits the claimed time: selected by policy.
        assert_eq!(admits(fingerprint, 100, 200), Ok(()));
        // Exact boundaries: not_before is inclusive, not_after exclusive.
        assert_eq!(admits(fingerprint, 123, 124), Ok(()));
        for (not_before, not_after) in [(100, 123), (124, 200)] {
            assert_eq!(
                admits(fingerprint, not_before, not_after),
                Err(StorageError::AuthenticationFailed)
            );
        }
        // A disabled key (row removed) verifies nothing: the manifest is the
        // control, not the clock.
        assert_eq!(
            require_trusted_signer(&header, &[]),
            Err(StorageError::AuthenticationFailed)
        );
        // Another key never matches this header.
        let other = SigningKey::from_seed(&[73; 64]);
        assert_eq!(
            admits(other.public_key().fingerprint(), 0, u64::MAX),
            Err(StorageError::AuthenticationFailed)
        );
        // A tampered header fails before any record is read.
        let (bytes, _) = BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?
            .finish(&signing_key)?;
        let mut tampered = bytes;
        let tampered_offset = BACKUP_MAGIC.len() + 2 + 4 + 8;
        if let Some(byte) = tampered.get_mut(tampered_offset) {
            *byte ^= 0x01;
        }
        assert!(
            verify_backup(
                std::io::Cursor::new(tampered),
                &master_key,
                &guard_root,
                &[BackupTrustKey::new(fingerprint, 100, 200)?],
                BACKUP_FIXED_STREAM_BYTES,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn streaming_and_verification_limits_reject_each_late_boundary() -> Result<(), StorageError> {
        let (header, master_key, guard_root, signing_key) = backup_boundary()?;
        let trust = BackupTrustKey::new(header.signing_key(), 0, u64::MAX)?;
        assert_eq!(
            require_trusted_signer(&header, &[trust, trust]),
            Err(StorageError::AuthenticationFailed)
        );

        let oversized_trust = vec![trust; MAX_BACKUP_TRUST_KEYS + 1];
        assert_eq!(
            verify_backup(
                std::io::Cursor::new(Vec::<u8>::new()),
                &master_key,
                &guard_root,
                &oversized_trust,
                BACKUP_FIXED_STREAM_BYTES,
            )
            .map(|_| ()),
            Err(StorageError::LimitExceeded)
        );

        // The first record that would take the room of the trailer is refused.
        let mut writer = BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?;
        assert_eq!(
            writer.write_record(&BackupRecord {
                table: TableId::KeyCheck,
                stored_key: StoredKey::new(KEY_CHECK_KEY.to_vec())?,
                record_schema: 1,
                sealed_record: Vec::new(),
            }),
            Err(StorageError::LimitExceeded)
        );

        let (bytes, _) = BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?
            .finish(&signing_key)?;
        assert_eq!(
            verify_backup(
                std::io::Cursor::new(bytes),
                &master_key,
                &guard_root,
                &[trust],
                BACKUP_FIXED_STREAM_BYTES - 1,
            )
            .map(|_| ()),
            Err(StorageError::LimitExceeded)
        );

        assert_eq!(
            read_frame(&mut BufReader::new(std::io::Cursor::new(
                0_u32.to_be_bytes()
            )))
            .map(|_| ()),
            Err(StorageError::LimitExceeded)
        );
        let too_large = u32::try_from(MAX_BACKUP_RECORD_BYTES)
            .map_err(|_| StorageError::Overflow)?
            .checked_add(1)
            .ok_or(StorageError::Overflow)?;
        assert_eq!(
            read_frame(&mut BufReader::new(std::io::Cursor::new(
                too_large.to_be_bytes()
            )))
            .map(|_| ()),
            Err(StorageError::LimitExceeded)
        );
        Ok(())
    }

    #[test]
    fn largest_record_body_encodes_exactly_at_the_record_ceiling() -> Result<(), StorageError> {
        let record = BackupRecord {
            table: TableId::EdgeOutbox,
            stored_key: StoredKey::new(vec![1; crate::MAX_STORED_KEY_BYTES])?,
            record_schema: 1,
            sealed_record: vec![2; crate::MAX_SEALED_RECORD_BYTES],
        };
        let encoded = record.encode()?;
        assert_eq!(encoded.len(), MAX_BACKUP_RECORD_BYTES);
        Ok(())
    }

    #[test]
    fn the_end_of_a_backup_must_match_the_state_it_names() -> Result<(), StorageError> {
        let (header, _, guard_root, _) = backup_boundary()?;
        let stream_bytes = BACKUP_FIXED_STREAM_BYTES;
        let verification = || complete_verification(&header, &guard_root, stream_bytes);
        let refused = |verification: BackupRecordVerification, stream_bytes| {
            assert_eq!(
                verification.finish(stream_bytes).map(|_| ()),
                Err(StorageError::StaleState)
            );
        };

        let mut no_key_check = verification()?;
        no_key_check.key_check_seen = false;
        refused(no_key_check, stream_bytes);
        let mut other_rows = verification()?;
        other_rows.logical_database_bytes += 1;
        refused(other_rows, stream_bytes);
        refused(verification()?, stream_bytes + 1);

        let commits: fn(&mut StateMetaTbs) = |state| state.storage_commit_sequence += 1;
        let manifests: fn(&mut StateMetaTbs) = |state| state.manifest_sequence += 1;
        for change in [commits, manifests] {
            let mut other_state = verification()?;
            let mut state = *other_state
                .state_meta
                .as_ref()
                .ok_or(StorageError::StaleState)?
                .tbs();
            change(&mut state);
            other_state.state_meta = Some(StateMeta::authenticate(
                state,
                header.source_header().complete_hash()?,
                &other_state.integrity_keys,
            )?);
            refused(other_state, stream_bytes);
        }
        Ok(())
    }

    #[test]
    fn reconstruction_accepts_an_exact_previous_generation_and_rejects_empty_head_metadata()
    -> Result<(), StorageError> {
        let checkpoint_hash = StorageDigest::from_bytes([73; 32]);
        let state = state_meta(0, 0, ZERO, checkpoint_hash)?;
        let network = NetworkId::from_bytes([1; 32]);
        let previous = LoginIndexKey::from_bytes([74; 32]);
        let current = LoginIndexKey::from_bytes([75; 32]);
        let mut transition = valid_reconstruction(checkpoint_hash)?;
        transition.login_key_state = Some(LoginIndexKeyState::transition(
            1,
            previous.key_id(network),
            current.key_id(network),
            1,
        )?);
        transition.login_generations = [Some((2, 1)), Some((1, 1))];
        transition.finish(&state)?;

        let mut unexpected_head = valid_reconstruction(checkpoint_hash)?;
        unexpected_head.last_manifest_sequence = Some(0);
        assert_eq!(
            unexpected_head.finish(&state),
            Err(StorageError::StaleState)
        );
        Ok(())
    }

    #[test]
    fn singleton_observers_reject_internally_inconsistent_rows() -> Result<(), StorageError> {
        let (header, master_key, guard_root, _) = backup_boundary()?;
        let key = StoredKey::new(
            agenc_relay_types::AccountRandomId::from_bytes([74; 16])
                .to_text()
                .into_bytes(),
        )?;
        let plaintext = crate::PersistentRecordValue::new(
            TableId::Account,
            1,
            1,
            1,
            None,
            Vec::new(),
            crate::domain_records::fixtures::live_body(TableId::Account, 1)?,
        )?
        .encode()?;
        let sealed = StorageSealContext::new(
            &master_key,
            database_binding(header.source_header()),
            header.source_header().tbs().storage_key_generation,
        )?
        .seal(TableId::Account, 1, [75; 24], &key, &plaintext)?;
        let wrong_key_check = BackupRecord {
            table: TableId::KeyCheck,
            stored_key: StoredKey::new(b"wrong-key-check".to_vec())?,
            record_schema: 1,
            sealed_record: Vec::new(),
        };
        let mut verification = BackupRecordVerification::new(&header, &guard_root)?;
        verification.observe_key_check(&wrong_key_check, &sealed, &plaintext)?;
        verification.key_check_seen = true;
        let key_check = BackupRecord {
            table: TableId::KeyCheck,
            stored_key: StoredKey::new(KEY_CHECK_KEY.to_vec())?,
            record_schema: 1,
            sealed_record: Vec::new(),
        };
        assert_eq!(
            verification.observe_key_check(&key_check, &sealed, &plaintext),
            Err(StorageError::AuthenticationFailed),
        );

        let wrong_state_meta = BackupRecord {
            table: TableId::StateMeta,
            stored_key: StoredKey::new(b"wrong-state-meta".to_vec())?,
            record_schema: 1,
            sealed_record: Vec::new(),
        };
        verification.observe_state_meta(&wrong_state_meta, &sealed, &plaintext)?;
        verification.state_meta = Some(state_meta(0, 0, ZERO, ZERO)?);
        let state_meta_record = BackupRecord {
            table: TableId::StateMeta,
            stored_key: StoredKey::new(STATE_META_KEY.to_vec())?,
            record_schema: 1,
            sealed_record: Vec::new(),
        };
        assert_eq!(
            verification.observe_state_meta(&state_meta_record, &sealed, &plaintext),
            Err(StorageError::StaleState),
        );

        let network = header.source_header().tbs().network_id;
        let current = LoginIndexKey::from_bytes([76; 32]);
        let previous = LoginIndexKey::from_bytes([77; 32]);
        let mut reconstruction = valid_reconstruction(ZERO)?;
        reconstruction.login_key_state = Some(LoginIndexKeyState::transition(
            1,
            previous.key_id(network),
            current.key_id(network),
            1,
        )?);
        assert_eq!(
            reconstruction.finish(&state_meta(0, 0, ZERO, ZERO)?),
            Err(StorageError::StaleState),
        );
        Ok(())
    }
}
