//! The backup stream: a header, all rows but the bulk ones, still sealed, and a signature.
//!
//! It is written and read row by row, so its length does not matter. What the format looks like is
//! in `docs/architecture.md`, section 6.6.

use std::io::{BufRead as _, BufReader, Read, Write};

use agenc_relay_crypto::{
    BackupStreamHasher, DatabaseBinding, OpenedStoragePlaintext, PUBLIC_KEY_BYTES, PublicKey,
    RollbackGuardRootKey, SIGNATURE_BYTES, Signature, SignatureDomain, SigningKey, StorageDigest,
    StorageIntegrityKeys, StorageMasterKey, sign, verify,
};
use agenc_relay_types::DatabaseId;

use crate::codec::{Decoder, Encoder};
use crate::control::verify_header_binding;
use crate::history_records::HistoryInventory;
use crate::redb_store::META_ROWS_CHARGE;
use crate::{
    DATABASE_HEADER_BYTES, DatabaseHeader, IntegrityCheckpoint, IntegrityManifest,
    LoginIndexKeyState, LoginIndexStoredKey, NONCE_RESERVATION_BYTES, NonceReservationState,
    SealedRecord, StateMeta, StateMetaTbs, StorageError, StorageFaultBoundary,
    StorageFaultInjector, StorageFaultSite, StoredKey, TableId, logical_record_charge,
};

const BACKUP_MAGIC: &[u8; 21] = b"AGENC-ARCD-BACKUP-V1\0";
const BACKUP_FORMAT: u16 = 1;
const BACKUP_HEADER_BYTES: usize =
    2 + DATABASE_HEADER_BYTES + NONCE_RESERVATION_BYTES + 8 + 16 + 32;
/// The number of rows, the digest of the signed bytes, the public key of the signer and its
/// signature.
const BACKUP_TRAILER_BYTES: usize = 8 + 32 + PUBLIC_KEY_BYTES + SIGNATURE_BYTES;
pub(crate) const BACKUP_RECORDS_OFFSET: u64 = 21 + 4 + BACKUP_HEADER_BYTES as u64;
pub(crate) const BACKUP_TRAILER_FRAME_BYTES: u64 = 4 + BACKUP_TRAILER_BYTES as u64;
/// The length of a backup without rows: magic bytes, header and trailer.
pub const BACKUP_FIXED_STREAM_BYTES: u64 = BACKUP_RECORDS_OFFSET + BACKUP_TRAILER_FRAME_BYTES;
/// The largest row, as [`BackupRecord::encode`] writes it: table, length of the key, key, version,
/// length of the sealed row, sealed row.
pub(crate) const MAX_BACKUP_RECORD_BYTES: usize =
    2 + 4 + crate::MAX_STORED_KEY_BYTES + 4 + 4 + crate::MAX_SEALED_RECORD_BYTES;
/// How many signing keys may be trusted.
pub(crate) const MAX_BACKUP_TRUST_KEYS: usize = 1_024;

/// The header of a backup: the database and its state, and the fingerprint of the key that signs the
/// backup. The public key itself is in the trailer.
pub struct BackupHeader {
    source_header: DatabaseHeader,
    source_nonce_reservation: NonceReservationState,
    created_at: u64,
    backup_id: [u8; 16],
    signing_key: [u8; 32],
}

impl BackupHeader {
    /// `signing_key` is the fingerprint of the key that will sign.
    pub fn new(
        source_header: DatabaseHeader,
        source_nonce_reservation: NonceReservationState,
        created_at: u64,
        backup_id: [u8; 16],
        signing_key: [u8; 32],
    ) -> Result<Self, StorageError> {
        verify_header_binding(&source_header, &source_nonce_reservation)?;
        Ok(Self {
            source_header,
            source_nonce_reservation,
            created_at,
            backup_id,
            signing_key,
        })
    }

    /// Writes the header.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(BACKUP_HEADER_BYTES, BACKUP_HEADER_BYTES)?;
        encoder.put_u16(BACKUP_FORMAT)?;
        encoder.put_fixed(&self.source_header.encode()?)?;
        encoder.put_fixed(&self.source_nonce_reservation.encode()?)?;
        encoder.put_u64(self.created_at)?;
        encoder.put_fixed(&self.backup_id)?;
        encoder.put_fixed(&self.signing_key)?;
        Ok(encoder.finish())
    }

    fn decode(encoded: &[u8], guard_root: &RollbackGuardRootKey) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != BACKUP_FORMAT {
            return Err(StorageError::UnsupportedVersion);
        }
        let source_header = DatabaseHeader::decode(decoder.take(DATABASE_HEADER_BYTES)?)?;
        let keys = source_header.tbs().integrity_keys(guard_root)?;
        let source_nonce_reservation = NonceReservationState::decode_and_verify(
            decoder.take(NONCE_RESERVATION_BYTES)?,
            &keys,
        )?;
        let created_at = decoder.u64()?;
        let backup_id = decoder.array()?;
        let signing_key = decoder.array()?;
        decoder.finish()?;
        verify_header_binding(&source_header, &source_nonce_reservation)?;
        Ok(Self {
            source_header,
            source_nonce_reservation,
            created_at,
            backup_id,
            signing_key,
        })
    }

    /// Returns the header of the database.
    #[must_use]
    pub const fn source_header(&self) -> &DatabaseHeader {
        &self.source_header
    }

    /// Returns the control record of the database.
    #[must_use]
    pub const fn source_nonce_reservation(&self) -> &NonceReservationState {
        &self.source_nonce_reservation
    }

    /// Returns the fingerprint of the key that signs the backup.
    #[must_use]
    pub const fn signing_key(&self) -> [u8; 32] {
        self.signing_key
    }

    /// Returns when the backup was made, in Unix seconds.
    #[must_use]
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }

    /// Returns the ID of the backup, which is also in the name of its file.
    #[must_use]
    pub const fn backup_id(&self) -> [u8; 16] {
        self.backup_id
    }
}

/// One row of a backup.
pub struct BackupRecord {
    table: TableId,
    stored_key: StoredKey,
    record_schema: u32,
    sealed_record: Vec<u8>,
}

impl BackupRecord {
    /// Takes a row. Table and version are in the sealed row too, and have to be the same there.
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

    /// Reads a row, without the length in front of it.
    pub fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        let table = TableId::from_u16(decoder.u16()?)?;
        let stored_key = StoredKey::new(decoder.vector_u32(crate::MAX_STORED_KEY_BYTES)?.to_vec())?;
        let record_schema = decoder.u32()?;
        let sealed_record = decoder.vector_u32(crate::MAX_SEALED_RECORD_BYTES)?.to_vec();
        decoder.finish()?;
        Self::new(table, stored_key, record_schema, sealed_record)
    }

    /// Writes the row, without the length in front of it.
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

    /// Returns the table.
    #[must_use]
    pub const fn table(&self) -> TableId {
        self.table
    }

    /// Returns the key.
    #[must_use]
    pub const fn stored_key(&self) -> &StoredKey {
        &self.stored_key
    }

    /// Returns the version of the content.
    #[must_use]
    pub const fn record_schema(&self) -> u32 {
        self.record_schema
    }

    /// Returns the sealed row.
    #[must_use]
    pub fn sealed_record(&self) -> &[u8] {
        &self.sealed_record
    }
}

/// The end of a backup.
///
/// No two signatures are equal, not even those of the same rows. Whoever compares backups compares
/// their digests.
struct BackupTrailer {
    record_count: u64,
    /// SHA-256 of all bytes before the length of the trailer.
    stream_digest: StorageDigest,
    /// The key whose fingerprint is in the header.
    signing_key: PublicKey,
    /// The signature of the digest.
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

/// Writes a backup.
pub struct BackupStreamWriter<W: Write> {
    output: W,
    hasher: BackupStreamHasher,
    record_count: u64,
    previous: Option<(TableId, Vec<u8>)>,
    signing_key: [u8; 32],
}

impl<W: Write> BackupStreamWriter<W> {
    /// Writes the header. The whole backup may have `maximum_bytes`.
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

    /// Writes a row. The rows come in the order of table and key.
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

    /// Signs everything and writes the trailer. The key has to be the one that the header names.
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

/// A signing key that the operator trusts, and for which time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackupTrustKey {
    fingerprint: [u8; 32],
    not_before: u64,
    not_after: u64,
}

impl BackupTrustKey {
    /// Trusts the key with this fingerprint for backups that were made at
    /// `not_before <= created_at < not_after`, in Unix seconds.
    ///
    /// The time of a backup is what its signer says. So this protects from no thief of a key: with
    /// the key anybody can sign an earlier time. A key that is not trusted any longer has to be
    /// taken out of the list.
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

    /// Whether this key may have signed a backup of this time.
    #[must_use]
    pub fn accepts(&self, fingerprint: &[u8; 32], created_at: u64) -> bool {
        self.fingerprint == *fingerprint
            && created_at >= self.not_before
            && created_at < self.not_after
    }
}

/// A backup in which everything is right.
pub struct VerifiedBackup {
    /// Its header.
    pub header: BackupHeader,
    /// Its length, the number of its rows and its digest.
    pub receipt: BackupReceipt,
    /// The counters of the database.
    pub state_meta: StateMeta,
}

/// What rows of a backup say about each other. When all of them are there, it is compared with the
/// counters of the database.
#[derive(Default)]
struct BackupReconstruction {
    login_key_state: Option<LoginIndexKeyState>,
    /// The keys of the login index that are in use, two at the most, and how many entries each has.
    login_generations: [Option<(u32, u64)>; 2],
    manifests: Option<ManifestChain>,
    /// The checkpoint that counts, and the one before it.
    checkpoints: Vec<IntegrityCheckpoint>,
}

/// Manifests that follow each other without a gap.
struct ManifestChain {
    first_sequence: u64,
    /// The hash that the first one names as the one before it.
    hash_before: StorageDigest,
    last_sequence: u64,
    last_hash: StorageDigest,
    last_state_generation: u64,
}

fn require_match(matches: bool) -> Result<(), StorageError> {
    if matches {
        Ok(())
    } else {
        Err(StorageError::StaleState)
    }
}

impl BackupReconstruction {
    /// Takes a row whose content is known to be right in itself.
    fn observe(
        &mut self,
        record: &BackupRecord,
        plaintext: &[u8],
        database_instance_id: DatabaseId,
    ) -> Result<(), StorageError> {
        match record.table() {
            TableId::LoginIndex => {
                let key = LoginIndexStoredKey::decode(record.stored_key().as_bytes())?;
                self.observe_login_generation(key.generation())
            }
            TableId::LoginIndexKeyState => {
                self.login_key_state = Some(LoginIndexKeyState::decode(plaintext)?);
                Ok(())
            }
            TableId::IntegrityManifest => {
                let manifest = IntegrityManifest::decode(plaintext)?;
                require_match(manifest.tbs().database_instance_id == database_instance_id)?;
                self.observe_manifest(&manifest)
            }
            TableId::IntegrityCheckpoint => {
                let checkpoint = IntegrityCheckpoint::decode(plaintext)?;
                require_match(checkpoint.tbs().database_instance_id == database_instance_id)?;
                self.checkpoints.push(checkpoint);
                require_match(self.checkpoints.len() <= 2)
            }
            // A relay does not start with an unfinished restore, so it makes no backup of one.
            TableId::StorageConstruction => Err(StorageError::InvalidEncoding),
            table if table.is_bulk() => Err(StorageError::InvalidEncoding),
            _ => Ok(()),
        }
    }

    fn observe_login_generation(&mut self, generation: u32) -> Result<(), StorageError> {
        for entry in &mut self.login_generations {
            let (known, count) = entry.get_or_insert((generation, 0));
            if *known == generation {
                *count = count.checked_add(1).ok_or(StorageError::Overflow)?;
                return Ok(());
            }
        }
        Err(StorageError::StaleState)
    }

    fn observe_manifest(&mut self, manifest: &IntegrityManifest) -> Result<(), StorageError> {
        let fields = manifest.tbs();
        let (first_sequence, hash_before) = match &self.manifests {
            None => (fields.manifest_sequence, fields.previous_manifest_hash),
            Some(chain) => {
                require_match(
                    chain.last_sequence.checked_add(1) == Some(fields.manifest_sequence)
                        && chain.last_hash == fields.previous_manifest_hash,
                )?;
                (chain.first_sequence, chain.hash_before)
            }
        };
        self.manifests = Some(ManifestChain {
            first_sequence,
            hash_before,
            last_sequence: fields.manifest_sequence,
            last_hash: manifest.manifest_hash(),
            last_state_generation: fields.resulting_state_generation,
        });
        Ok(())
    }

    fn finish(&self, state: &StateMetaTbs) -> Result<(), StorageError> {
        self.check_login_index()?;
        let cut = state.checkpoint_manifest_sequence;
        // The manifests lead from the checkpoint to the state.
        let cut_hash = match &self.manifests {
            None => {
                require_match(state.manifest_sequence == cut)?;
                state.latest_manifest_hash
            }
            Some(chain) => {
                require_match(
                    chain.first_sequence.checked_sub(1) == Some(cut)
                        && chain.last_sequence == state.manifest_sequence
                        && chain.last_hash == state.latest_manifest_hash
                        && chain.last_state_generation == state.state_generation,
                )?;
                chain.hash_before
            }
        };
        let (active, hash_before) = match self.checkpoints.as_slice() {
            // The one that a new database begins with.
            [active] if cut == 0 => (active, StorageDigest::from_bytes([0; 32])),
            [before, active] => (active, before.checkpoint_hash()),
            _ => return Err(StorageError::StaleState),
        };
        require_match(
            active.checkpoint_hash() == state.checkpoint_hash
                && active.tbs().cut_manifest_sequence == cut
                && active.tbs().cut_manifest_hash == cut_hash
                && active.tbs().previous_checkpoint_hash == hash_before,
        )
    }

    /// Every entry of the login index belongs to the present key or to the one before it, and of
    /// the latter there are as many as are counted.
    fn check_login_index(&self) -> Result<(), StorageError> {
        let keys = self
            .login_key_state
            .as_ref()
            .ok_or(StorageError::StaleState)?;
        let mut previous_entries = 0;
        for (generation, count) in self.login_generations.into_iter().flatten() {
            if generation != keys.current_generation() {
                require_match(keys.previous() == Some((generation, count)))?;
                previous_entries = count;
            }
        }
        require_match(keys.previous().map_or(0, |(_, count)| count) == previous_entries)
    }
}

/// Names a backup. Two with the same receipt have the same rows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackupReceipt {
    /// The length of the backup.
    pub stream_bytes: u64,
    /// The number of its rows.
    pub record_count: u64,
    /// The digest that is signed.
    pub stream_digest: StorageDigest,
}

/// Reads a whole backup and checks everything in it. The relay checks a backup that it has just
/// written in the same way, but bit by bit.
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

/// Checks a backup bit by bit, so that the storage can do other work in between.
///
/// [`Self::start`] reads the header, [`Self::step`] some rows, and [`Self::finish`] compares the
/// trailer with everything that was read.
pub(crate) struct BackupStreamVerifier<R: Read> {
    input: BufReader<R>,
    hasher: BackupStreamHasher,
    header: BackupHeader,
    verification: BackupRecordVerification,
    trailer_frame: Option<Vec<u8>>,
}

impl<R: Read> BackupStreamVerifier<R> {
    /// Reads the header. The key that it names has to be trusted.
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

    /// Reads at least one row, and more until there are `maximum_records` of them or
    /// `maximum_bytes`. Returns whether the trailer is reached: the last frame, if it is as long as
    /// a trailer.
    pub(crate) fn step(
        &mut self,
        source_master_key: &StorageMasterKey,
        faults: &StorageFaultInjector,
        maximum_records: usize,
        maximum_bytes: usize,
    ) -> Result<bool, StorageError> {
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

    /// Compares the trailer with what was read.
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
        let state_meta = self.verification.finish(stream_bytes)?;
        Ok(VerifiedBackup {
            header: self.header,
            receipt: BackupReceipt {
                stream_bytes,
                record_count: trailer.record_count,
                stream_digest: trailer.stream_digest,
            },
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

/// Reads a length and as many bytes: a row or the trailer.
fn read_frame<R: Read>(input: &mut BufReader<R>) -> Result<([u8; 4], Vec<u8>), StorageError> {
    let mut length_bytes = [0_u8; 4];
    input.read_exact(&mut length_bytes).map_err(io_rejected)?;
    let length =
        usize::try_from(u32::from_be_bytes(length_bytes)).map_err(|_| StorageError::Overflow)?;
    if length == 0 || length > MAX_BACKUP_RECORD_BYTES {
        return Err(StorageError::InvalidEncoding);
    }
    let mut encoded = Vec::new();
    encoded
        .try_reserve_exact(length)
        .map_err(|_| StorageError::AllocationFailed)?;
    encoded.resize(length, 0);
    input.read_exact(&mut encoded).map_err(io_rejected)?;
    Ok((length_bytes, encoded))
}

/// Exactly one of the entries has to trust the signer for the time of the backup.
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

/// Checks the rows of a backup, one after the other: before it is written, and when it is read.
pub(crate) struct BackupRecordVerification {
    history_inventory: HistoryInventory,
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
        let integrity_keys = source_header.tbs().integrity_keys(source_guard_root)?;
        Ok(Self {
            history_inventory: HistoryInventory::default(),
            source_header,
            reservation: *header.source_nonce_reservation().tbs(),
            binding: source_header.tbs().binding(),
            integrity_keys,
            record_count: 0,
            logical_database_bytes: META_ROWS_CHARGE,
            previous: None,
            state_meta: None,
            key_check_seen: false,
            reconstruction: BackupReconstruction::default(),
        })
    }

    /// Returns how many rows there were.
    pub(crate) const fn record_count(&self) -> u64 {
        self.record_count
    }

    /// Checks the next row and returns its content. The rows come in the order of table and key.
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
        match record.table() {
            TableId::KeyCheck => self.observe_key_check(&sealed, exposed)?,
            TableId::StateMeta => self.observe_state_meta(&sealed, exposed)?,
            _ => {}
        }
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
        sealed: &SealedRecord<'_>,
        plaintext: &[u8],
    ) -> Result<(), StorageError> {
        let expected = self.source_header.tbs().key_check_plaintext()?;
        if sealed.record_id()? != self.source_header.key_check_object_id()
            || plaintext != expected.as_bytes()
        {
            return Err(StorageError::AuthenticationFailed);
        }
        self.key_check_seen = true;
        Ok(())
    }

    fn observe_state_meta(
        &mut self,
        sealed: &SealedRecord<'_>,
        plaintext: &[u8],
    ) -> Result<(), StorageError> {
        require_match(sealed.record_id()? == self.reservation.state_meta_record_id)?;
        self.state_meta = Some(StateMeta::decode_and_verify(
            plaintext,
            self.source_header.complete_hash()?,
            &self.integrity_keys,
        )?);
        Ok(())
    }

    /// Compares all rows and the length of the backup with the counters of the database, and
    /// returns these.
    pub(crate) fn finish(self, stream_bytes: u64) -> Result<StateMeta, StorageError> {
        let state_meta = self.state_meta.ok_or(StorageError::InvalidEncoding)?;
        let state = state_meta.tbs();
        require_match(
            self.key_check_seen
                && state.logical_database_bytes == self.logical_database_bytes
                && state.backup_stream_bytes == stream_bytes
                && state.storage_commit_sequence == self.reservation.storage_commit_sequence,
        )?;
        self.history_inventory.finish()?;
        self.reconstruction.finish(state)?;
        Ok(state_meta)
    }
}

/// Hashes the bytes before the trailer. It refuses the first one that would leave no room for the
/// trailer in a backup of `maximum_bytes`.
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

/// The disk is not to blame for a backup that ends too early: it was not copied to its end.
fn io_rejected(error: std::io::Error) -> StorageError {
    if error.kind() == std::io::ErrorKind::UnexpectedEof {
        return StorageError::InvalidEncoding;
    }
    crate::filesystem_rejected(error)
}

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::LoginIndexKey;
    use agenc_relay_types::{NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

    use super::*;
    use crate::{
        DatabaseHeaderTbs, IntegrityCheckpointTbs, IntegrityManifestTbs, IntegrityRecordMutation,
        IntegrityRecordVersion, KEY_CHECK_STORED_KEY, NonceReservationTbs, StorageSealContext,
    };

    const ZERO: StorageDigest = StorageDigest::from_bytes([0; 32]);
    const DATABASE: DatabaseId = DatabaseId::from_bytes([3; 16]);
    const OTHER_DATABASE: DatabaseId = DatabaseId::from_bytes([4; 16]);

    fn row(table: TableId, key: Vec<u8>) -> Result<BackupRecord, StorageError> {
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
            StoredKey::new(vec![1])?,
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
        cut: u64,
        cut_hash: StorageDigest,
        previous_hash: StorageDigest,
    ) -> Result<IntegrityCheckpoint, StorageError> {
        IntegrityCheckpoint::new(IntegrityCheckpointTbs {
            database_instance_id: database,
            cut_storage_commit_sequence: cut,
            cut_manifest_sequence: cut,
            cut_state_generation: cut,
            cut_manifest_hash: cut_hash,
            tracked_record_count: 0,
            tracked_state_digest: ZERO,
            previous_checkpoint_hash: previous_hash,
            installation_storage_commit_sequence: cut + 1,
            installation_manifest_sequence: cut,
        })
    }

    /// The rows that a backup compares with each other, and the counters that they have to fit.
    struct Rows {
        key_state: Option<LoginIndexKeyState>,
        /// With which key of the login index each entry was made.
        login_entries: Vec<u32>,
        manifests: Vec<IntegrityManifest>,
        checkpoints: Vec<IntegrityCheckpoint>,
        state: StateMetaTbs,
    }

    impl Rows {
        /// `sequence` batches, of which a checkpoint has replaced the manifests of the first `cut`.
        fn new(cut: u64, sequence: u64) -> Result<Self, StorageError> {
            let mut hash = ZERO;
            let mut cut_hash = ZERO;
            let mut manifests = Vec::new();
            for number in 1..=sequence {
                let next = manifest(DATABASE, number, hash)?;
                hash = next.manifest_hash();
                if number <= cut {
                    cut_hash = hash;
                } else {
                    manifests.push(next);
                }
            }
            let first = checkpoint(DATABASE, 0, ZERO, ZERO)?;
            let mut checkpoint_hash = first.checkpoint_hash();
            let mut checkpoints = vec![first];
            if cut > 0 {
                let last = checkpoint(DATABASE, cut, cut_hash, checkpoint_hash)?;
                checkpoint_hash = last.checkpoint_hash();
                checkpoints.push(last);
            }
            Ok(Self {
                key_state: Some(LoginIndexKeyState::stable(1, login_key_id(1))?),
                login_entries: Vec::new(),
                manifests,
                checkpoints,
                state: StateMetaTbs {
                    storage_commit_sequence: sequence,
                    manifest_sequence: sequence,
                    state_generation: sequence,
                    logical_database_bytes: 1,
                    bulk_database_bytes: 0,
                    backup_stream_bytes: 1,
                    checkpoint_manifest_sequence: cut,
                    latest_manifest_hash: hash,
                    checkpoint_hash,
                },
            })
        }

        fn check(&self) -> Result<(), StorageError> {
            let mut reconstruction = BackupReconstruction::default();
            let mut observe = |table, key: &[u8], plaintext: &[u8]| {
                reconstruction.observe(&row(table, key.to_vec())?, plaintext, DATABASE)
            };
            for generation in &self.login_entries {
                let key = [&generation.to_be_bytes()[..], &[7; 32]].concat();
                observe(TableId::LoginIndex, &key, &[])?;
            }
            for manifest in &self.manifests {
                observe(TableId::IntegrityManifest, &[1; 8], &manifest.encode()?)?;
            }
            for checkpoint in &self.checkpoints {
                observe(TableId::IntegrityCheckpoint, &[1; 8], &checkpoint.encode()?)?;
            }
            if let Some(state) = &self.key_state {
                let key = crate::LOGIN_INDEX_KEY_STATE_KEY;
                observe(TableId::LoginIndexKeyState, key, &state.encode()?)?;
            }
            reconstruction.finish(&self.state)
        }
    }

    fn login_key_id(number: u8) -> agenc_relay_crypto::LoginIndexKeyId {
        LoginIndexKey::from_bytes([number; 32]).key_id(NetworkId::from_bytes([1; 32]))
    }

    #[test]
    fn the_manifests_of_a_backup_lead_from_its_checkpoint_to_its_state() -> Result<(), StorageError>
    {
        for (cut, sequence) in [(0, 0), (0, 3), (3, 3), (2, 5)] {
            assert_eq!(Rows::new(cut, sequence)?.check(), Ok(()));
        }

        type Change = fn(&mut Rows) -> Result<(), StorageError>;
        let changes: [(&str, Change); 16] = [
            ("the first manifest is missing", |rows| {
                rows.manifests.remove(0);
                Ok(())
            }),
            ("a manifest in the middle is missing", |rows| {
                rows.manifests.remove(1);
                Ok(())
            }),
            ("the last manifest is missing", |rows| {
                rows.manifests.pop();
                Ok(())
            }),
            ("all manifests are missing", |rows| {
                rows.manifests.clear();
                Ok(())
            }),
            ("a manifest follows another one", |rows| {
                rows.manifests[1] = manifest(DATABASE, 4, ZERO)?;
                Ok(())
            }),
            ("a manifest belongs to another database", |rows| {
                rows.manifests[0] = manifest(OTHER_DATABASE, 3, ZERO)?;
                Ok(())
            }),
            ("the last manifest leads to another state", |rows| {
                rows.state.state_generation += 1;
                Ok(())
            }),
            ("the state names another last manifest", |rows| {
                rows.state.latest_manifest_hash = ZERO;
                Ok(())
            }),
            ("the state names another checkpoint", |rows| {
                rows.state.checkpoint_hash = ZERO;
                Ok(())
            }),
            ("the state names another cut", |rows| {
                rows.state.checkpoint_manifest_sequence += 1;
                Ok(())
            }),
            ("the checkpoint is missing", |rows| {
                rows.checkpoints.pop();
                Ok(())
            }),
            ("the checkpoint before it is missing", |rows| {
                rows.checkpoints.remove(0);
                Ok(())
            }),
            ("there are too many checkpoints", |rows| {
                rows.checkpoints
                    .insert(1, checkpoint(DATABASE, 1, ZERO, ZERO)?);
                Ok(())
            }),
            ("the checkpoint before it is another one", |rows| {
                rows.checkpoints[0] = checkpoint(DATABASE, 1, ZERO, ZERO)?;
                Ok(())
            }),
            ("the checkpoint covers other manifests", |rows| {
                let before = rows.checkpoints[0].checkpoint_hash();
                rows.checkpoints[1] = checkpoint(DATABASE, 2, ZERO, before)?;
                rows.state.checkpoint_hash = rows.checkpoints[1].checkpoint_hash();
                Ok(())
            }),
            ("a checkpoint belongs to another database", |rows| {
                rows.checkpoints[0] = checkpoint(OTHER_DATABASE, 0, ZERO, ZERO)?;
                Ok(())
            }),
        ];
        for (name, change) in changes {
            let mut rows = Rows::new(2, 5)?;
            change(&mut rows)?;
            assert_eq!(rows.check(), Err(StorageError::StaleState), "{name}");
        }

        // The checkpoint of a new database is the only one, and there was none before it.
        let mut two = Rows::new(0, 3)?;
        two.checkpoints = Rows::new(2, 5)?.checkpoints;
        assert_eq!(two.check(), Err(StorageError::StaleState));
        let mut other_first = Rows::new(0, 3)?;
        other_first.checkpoints[0] =
            checkpoint(DATABASE, 0, ZERO, other_first.state.checkpoint_hash)?;
        other_first.state.checkpoint_hash = other_first.checkpoints[0].checkpoint_hash();
        assert_eq!(other_first.check(), Err(StorageError::StaleState));
        Ok(())
    }

    #[test]
    fn every_login_of_a_backup_was_stored_with_a_key_in_use() -> Result<(), StorageError> {
        let one_key = LoginIndexKeyState::stable(1, login_key_id(1))?;
        let two_keys = LoginIndexKeyState::transition(1, login_key_id(1), login_key_id(2), 2)?;
        let cases: [(Option<&LoginIndexKeyState>, &[u32], bool); 11] = [
            (Some(&one_key), &[], true),
            (Some(&one_key), &[1, 1], true),
            (Some(&one_key), &[1, 2], false),
            (Some(&one_key), &[2], false),
            (None, &[], false),
            (Some(&two_keys), &[1, 1], true),
            (Some(&two_keys), &[1, 1, 2, 2, 2], true),
            // Two entries of the older key are counted.
            (Some(&two_keys), &[1, 2], false),
            (Some(&two_keys), &[1, 1, 1], false),
            (Some(&two_keys), &[2], false),
            (Some(&two_keys), &[1, 1, 2, 3], false),
        ];
        for (key_state, entries, is_right) in cases {
            let mut rows = Rows::new(0, 0)?;
            rows.key_state = key_state.cloned();
            rows.login_entries = entries.to_vec();
            assert_eq!(rows.check().is_ok(), is_right, "{entries:?}");
        }
        Ok(())
    }

    #[test]
    fn a_backup_has_neither_bulk_rows_nor_an_unfinished_restore() -> Result<(), StorageError> {
        for table in TableId::ALL {
            let is_refused = table.is_bulk() || table == TableId::StorageConstruction;
            let has_rule = matches!(
                table,
                TableId::LoginIndex
                    | TableId::LoginIndexKeyState
                    | TableId::IntegrityManifest
                    | TableId::IntegrityCheckpoint
            );
            if !has_rule {
                let observed =
                    BackupReconstruction::default().observe(&row(table, vec![1])?, &[], DATABASE);
                let expected = if is_refused {
                    Err(StorageError::InvalidEncoding)
                } else {
                    Ok(())
                };
                assert_eq!(observed, expected, "{table:?}");
            }
        }
        Ok(())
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
        let database = DATABASE;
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
        let integrity_keys = header.tbs().integrity_keys(&guard_root)?;
        let state_meta_record_id = StorageDigest::from_bytes([68; 32]);
        let reservation = NonceReservationState::authenticate(
            NonceReservationTbs {
                database_instance_id: database,
                nonces_reserved: 0,
                storage_commit_sequence: 0,
                database_header_hash: header.complete_hash()?,
                state_meta_record_id,
            },
            &integrity_keys,
        )?;
        let signing_key = SigningKey::from_seed(&[69; 64]);
        let backup_header = BackupHeader::new(
            header,
            reservation,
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

    #[test]
    fn a_header_and_a_trailer_have_one_version_and_one_length() -> Result<(), StorageError> {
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
        Ok(())
    }

    #[test]
    fn a_key_vouches_for_the_time_for_which_it_is_trusted() -> Result<(), StorageError> {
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

    /// The time is what the header says. Nothing shows when the backup was really made.
    #[test]
    fn exactly_one_trusted_key_has_to_fit_the_header() -> Result<(), StorageError> {
        let (header, ..) = backup_boundary()?;
        assert_eq!(header.created_at(), 123);
        let key = |fingerprint, from, until| BackupTrustKey::new(fingerprint, from, until);
        let signer = header.signing_key();
        let refused = Err(StorageError::AuthenticationFailed);
        for (trusted, expected) in [
            (vec![key(signer, 123, 124)?], Ok(())),
            (
                vec![key([1; 32], 0, u64::MAX)?, key(signer, 100, 200)?],
                Ok(()),
            ),
            (vec![], refused),
            (vec![key([1; 32], 0, u64::MAX)?], refused),
            (vec![key(signer, 100, 123)?], refused),
            (vec![key(signer, 124, 200)?], refused),
            (
                vec![key(signer, 100, 200)?, key(signer, 100, 200)?],
                refused,
            ),
        ] {
            assert_eq!(require_trusted_signer(&header, &trusted), expected);
        }
        Ok(())
    }

    #[test]
    fn a_backup_above_its_limit_is_neither_written_nor_read() -> Result<(), StorageError> {
        let (header, master_key, guard_root, signing_key) = backup_boundary()?;
        let trust = BackupTrustKey::new(header.signing_key(), 0, u64::MAX)?;
        let refused = Err(StorageError::LimitExceeded);
        // The first row that would take the room of the trailer.
        let mut writer = BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?;
        let key_check = row(TableId::KeyCheck, KEY_CHECK_STORED_KEY.to_vec())?;
        assert_eq!(writer.write_record(&key_check), refused);

        let (bytes, _) = BackupStreamWriter::start(Vec::new(), &header, BACKUP_FIXED_STREAM_BYTES)?
            .finish(&signing_key)?;
        let read = |trusted: &[BackupTrustKey], maximum_bytes| {
            let bytes = bytes.as_slice();
            verify_backup(bytes, &master_key, &guard_root, trusted, maximum_bytes).map(|_| ())
        };
        assert_eq!(read(&[trust], BACKUP_FIXED_STREAM_BYTES - 1), refused);
        let too_many = vec![trust; MAX_BACKUP_TRUST_KEYS + 1];
        assert_eq!(read(&too_many, BACKUP_FIXED_STREAM_BYTES), refused);
        Ok(())
    }

    #[test]
    fn a_length_that_no_row_can_have_is_damage() -> Result<(), StorageError> {
        let row = BackupRecord {
            table: TableId::EdgeOutbox,
            stored_key: StoredKey::new(vec![1; crate::MAX_STORED_KEY_BYTES])?,
            record_schema: 1,
            sealed_record: vec![2; crate::MAX_SEALED_RECORD_BYTES],
        };
        assert_eq!(row.encode()?.len(), MAX_BACKUP_RECORD_BYTES);

        let largest = u32::try_from(MAX_BACKUP_RECORD_BYTES).map_err(|_| StorageError::Overflow)?;
        for length in [0, largest + 1, u32::MAX] {
            let frame = length.to_be_bytes();
            assert_eq!(
                read_frame(&mut BufReader::new(frame.as_slice())).map(|_| ()),
                Err(StorageError::InvalidEncoding)
            );
        }
        Ok(())
    }

    fn complete_verification(
        header: &BackupHeader,
        guard_root: &RollbackGuardRootKey,
        stream_bytes: u64,
    ) -> Result<BackupRecordVerification, StorageError> {
        let mut verification = BackupRecordVerification::new(header, guard_root)?;
        let source = header.source_header();
        let keys = source.tbs().integrity_keys(guard_root)?;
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
    fn the_key_check_and_the_counters_are_the_rows_that_the_header_names()
    -> Result<(), StorageError> {
        let (header, master_key, guard_root, _) = backup_boundary()?;
        let source = header.source_header();
        let mut verification = BackupRecordVerification::new(&header, &guard_root)?;
        let plaintext = source.tbs().key_check_plaintext()?;
        let key = StoredKey::new(KEY_CHECK_STORED_KEY.to_vec())?;
        let other = StorageSealContext::new(&master_key, source.tbs().binding(), 1)?.seal(
            TableId::KeyCheck,
            1,
            [75; 24],
            &key,
            plaintext.as_bytes(),
        )?;
        assert_eq!(
            verification.observe_key_check(&other, plaintext.as_bytes()),
            Err(StorageError::AuthenticationFailed),
        );
        assert_eq!(
            verification.observe_state_meta(&other, plaintext.as_bytes()),
            Err(StorageError::StaleState),
        );
        Ok(())
    }
}
