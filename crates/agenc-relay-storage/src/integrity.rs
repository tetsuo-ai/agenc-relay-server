//! The integrity ledger. Each batch leaves a manifest of the rows that it changed, and a checkpoint
//! takes the place of the manifests before it. And how many bytes a row counts.

use agenc_relay_crypto::{
    MAX_STORAGE_PLAINTEXT_BYTES, StorageDigest, integrity_checkpoint_hash, integrity_manifest_hash,
    tracked_record_commitment,
};
use agenc_relay_types::DatabaseId;

use crate::codec::{Decoder, Encoder};
use crate::{
    ExistingRecord, MAX_SEALED_RECORD_BYTES, MAX_STORED_KEY_BYTES, MAX_TRACKED_MUTATIONS,
    StorageError, StoredKey, TableId,
};

const CHECKPOINT_TBS_BYTES: usize = 162;
/// What the hash of a tracked row covers besides its key: the number of the table (2), the length
/// of the key (4), the version of the content (4) and the hash of the sealed row (32).
const TRACKED_ROW_BYTES: usize = 42;
/// The length of a checkpoint.
pub const INTEGRITY_CHECKPOINT_BYTES: usize = 194;

/// A row before or after a batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntegrityRecordVersion {
    /// The row is not there.
    Absent,
    /// The row is there.
    Present {
        /// The version of its content, which is never 0.
        record_schema: u32,
        /// The hash of the sealed row.
        sealed_record_id: StorageDigest,
    },
}

impl IntegrityRecordVersion {
    /// Names the row that is stored, if one is.
    pub(crate) fn of(record: Option<ExistingRecord>) -> Self {
        record.map_or(Self::Absent, |record| Self::Present {
            record_schema: record.record_schema(),
            sealed_record_id: record.sealed_record_id(),
        })
    }

    fn encode(&self, encoder: &mut Encoder) -> Result<(), StorageError> {
        match self {
            Self::Absent => {
                encoder.put_u16(0)?;
                encoder.put_u32(0)?;
                encoder.put_vector_u32(&[])
            }
            Self::Present {
                record_schema,
                sealed_record_id,
            } => {
                if *record_schema == 0 {
                    return Err(StorageError::InvalidEncoding);
                }
                encoder.put_u16(1)?;
                encoder.put_u32(*record_schema)?;
                encoder.put_vector_u32(sealed_record_id.as_bytes())
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        let presence = decoder.u16()?;
        let record_schema = decoder.u32()?;
        let identifier = decoder.vector_u32(32)?;
        match (presence, record_schema, identifier.len()) {
            (0, 0, 0) => Ok(Self::Absent),
            (1, schema, 32) if schema != 0 => Ok(Self::Present {
                record_schema: schema,
                sealed_record_id: StorageDigest::from_bytes(
                    identifier
                        .try_into()
                        .map_err(|_| StorageError::InvalidEncoding)?,
                ),
            }),
            _ => Err(StorageError::InvalidEncoding),
        }
    }
}

/// What a batch did to one tracked row.
#[derive(Clone, Eq, PartialEq)]
pub struct IntegrityRecordMutation {
    table: TableId,
    stored_key: StoredKey,
    before: IntegrityRecordVersion,
    after: IntegrityRecordVersion,
}

impl IntegrityRecordMutation {
    /// Takes a change of a tracked row. A row that stays as it is does not belong in a manifest.
    pub fn new(
        table: TableId,
        stored_key: StoredKey,
        before: IntegrityRecordVersion,
        after: IntegrityRecordVersion,
    ) -> Result<Self, StorageError> {
        if !table.is_integrity_tracked() || before == after {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            table,
            stored_key,
            before,
            after,
        })
    }

    fn place(&self) -> (TableId, &[u8]) {
        (self.table, self.stored_key.as_bytes())
    }

    fn encode(&self, encoder: &mut Encoder) -> Result<(), StorageError> {
        encoder.put_u16(self.table.as_u16())?;
        encoder.put_vector_u32(self.stored_key.as_bytes())?;
        self.before.encode(encoder)?;
        self.after.encode(encoder)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        Self::new(
            TableId::from_u16(decoder.u16()?)?,
            StoredKey::new(decoder.vector_u32(MAX_STORED_KEY_BYTES)?.to_vec())?,
            IntegrityRecordVersion::decode(decoder)?,
            IntegrityRecordVersion::decode(decoder)?,
        )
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

    /// Returns the row as it was.
    #[must_use]
    pub const fn before(&self) -> IntegrityRecordVersion {
        self.before
    }

    /// Returns the row as it is afterwards.
    #[must_use]
    pub const fn after(&self) -> IntegrityRecordVersion {
        self.after
    }
}

/// The content of a manifest, without its hash.
pub struct IntegrityManifestTbs {
    /// The database.
    pub database_instance_id: DatabaseId,
    /// The number of the manifest. The first one has the number 1.
    pub manifest_sequence: u64,
    /// The number of the commit that stored the batch.
    pub storage_commit_sequence: u64,
    /// The number of the state before the batch.
    pub previous_state_generation: u64,
    /// The number of the state after it.
    pub resulting_state_generation: u64,
    /// The hash of the manifest before this one.
    pub previous_manifest_hash: StorageDigest,
    mutations: Vec<IntegrityRecordMutation>,
}

impl IntegrityManifestTbs {
    /// Takes the changes of a batch in any order. There has to be at least one, and only one for
    /// each row.
    pub fn new(
        database_instance_id: DatabaseId,
        manifest_sequence: u64,
        storage_commit_sequence: u64,
        previous_state_generation: u64,
        resulting_state_generation: u64,
        previous_manifest_hash: StorageDigest,
        mut mutations: Vec<IntegrityRecordMutation>,
    ) -> Result<Self, StorageError> {
        mutations.sort_by(|one, next| one.place().cmp(&next.place()));
        let manifest = Self {
            database_instance_id,
            manifest_sequence,
            storage_commit_sequence,
            previous_state_generation,
            resulting_state_generation,
            previous_manifest_hash,
            mutations,
        };
        manifest.validate()?;
        Ok(manifest)
    }

    fn validate(&self) -> Result<(), StorageError> {
        let is_right = self.manifest_sequence != 0
            && (1..=MAX_TRACKED_MUTATIONS).contains(&self.mutations.len())
            && self
                .mutations
                .is_sorted_by(|one, next| one.place() < next.place());
        if is_right {
            Ok(())
        } else {
            Err(StorageError::InvalidEncoding)
        }
    }

    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder = Encoder::with_capacity(256, MAX_STORAGE_PLAINTEXT_BYTES)?;
        encoder.put_u16(1)?;
        encoder.put_fixed(self.database_instance_id.as_bytes())?;
        encoder.put_u64(self.manifest_sequence)?;
        encoder.put_u64(self.storage_commit_sequence)?;
        encoder.put_u64(self.previous_state_generation)?;
        encoder.put_u64(self.resulting_state_generation)?;
        encoder.put_fixed(self.previous_manifest_hash.as_bytes())?;
        encoder
            .put_u32(u32::try_from(self.mutations.len()).map_err(|_| StorageError::Overflow)?)?;
        for mutation in &self.mutations {
            mutation.encode(&mut encoder)?;
        }
        Ok(encoder.finish())
    }

    fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        if decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let mut manifest = Self {
            database_instance_id: DatabaseId::from_bytes(decoder.array()?),
            manifest_sequence: decoder.u64()?,
            storage_commit_sequence: decoder.u64()?,
            previous_state_generation: decoder.u64()?,
            resulting_state_generation: decoder.u64()?,
            previous_manifest_hash: StorageDigest::from_bytes(decoder.array()?),
            mutations: Vec::new(),
        };
        let count = usize::try_from(decoder.u32()?).map_err(|_| StorageError::Overflow)?;
        if count > MAX_TRACKED_MUTATIONS {
            return Err(StorageError::InvalidEncoding);
        }
        manifest
            .mutations
            .try_reserve_exact(count)
            .map_err(|_| StorageError::AllocationFailed)?;
        for _ in 0..count {
            let mutation = IntegrityRecordMutation::decode(&mut decoder)?;
            manifest.mutations.push(mutation);
        }
        decoder.finish()?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Returns the changes in the order of table and key.
    #[must_use]
    pub fn mutations(&self) -> &[IntegrityRecordMutation] {
        &self.mutations
    }
}

/// What one batch did to the tracked rows, and the hash of that.
pub struct IntegrityManifest {
    tbs: IntegrityManifestTbs,
    manifest_hash: StorageDigest,
}

impl IntegrityManifest {
    /// Hashes the content of a manifest.
    pub fn new(tbs: IntegrityManifestTbs) -> Result<Self, StorageError> {
        let manifest_hash = integrity_manifest_hash(&tbs.encode()?)?;
        Ok(Self { tbs, manifest_hash })
    }

    /// Reads a manifest and compares its hash.
    pub fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let (content, hash) = encoded
            .split_last_chunk::<32>()
            .ok_or(StorageError::InvalidEncoding)?;
        let tbs = IntegrityManifestTbs::decode(content)?;
        let manifest_hash = integrity_manifest_hash(content)?;
        if manifest_hash != StorageDigest::from_bytes(*hash) {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(Self { tbs, manifest_hash })
    }

    /// Writes the manifest.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoded = self.tbs.encode()?;
        encoded.extend_from_slice(self.manifest_hash.as_bytes());
        Ok(encoded)
    }

    /// Returns the content.
    #[must_use]
    pub const fn tbs(&self) -> &IntegrityManifestTbs {
        &self.tbs
    }

    /// Returns the hash.
    #[must_use]
    pub const fn manifest_hash(&self) -> StorageDigest {
        self.manifest_hash
    }
}

/// The content of a checkpoint, without its hash. It says how many tracked rows there were at its
/// cut, which is the state after a certain manifest, and what their digest was.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IntegrityCheckpointTbs {
    /// The database.
    pub database_instance_id: DatabaseId,
    /// The number of the last commit at the cut.
    pub cut_storage_commit_sequence: u64,
    /// The number of the last manifest at the cut.
    pub cut_manifest_sequence: u64,
    /// The number of the state at the cut.
    pub cut_state_generation: u64,
    /// The hash of the last manifest at the cut.
    pub cut_manifest_hash: StorageDigest,
    /// The number of tracked rows at the cut.
    pub tracked_record_count: u64,
    /// The digest of these rows.
    pub tracked_state_digest: StorageDigest,
    /// The hash of the checkpoint before this one.
    pub previous_checkpoint_hash: StorageDigest,
    /// The number of the commit that stored the checkpoint.
    pub installation_storage_commit_sequence: u64,
    /// The number of the last manifest at that time.
    pub installation_manifest_sequence: u64,
}

impl IntegrityCheckpointTbs {
    fn validate(&self) -> Result<(), StorageError> {
        if self.installation_manifest_sequence < self.cut_manifest_sequence {
            return Err(StorageError::StaleState);
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, StorageError> {
        self.validate()?;
        let mut encoder = Encoder::with_capacity(CHECKPOINT_TBS_BYTES, CHECKPOINT_TBS_BYTES)?;
        encoder.put_u16(1)?;
        encoder.put_fixed(self.database_instance_id.as_bytes())?;
        encoder.put_u64(self.cut_storage_commit_sequence)?;
        encoder.put_u64(self.cut_manifest_sequence)?;
        encoder.put_u64(self.cut_state_generation)?;
        encoder.put_fixed(self.cut_manifest_hash.as_bytes())?;
        encoder.put_u64(self.tracked_record_count)?;
        encoder.put_fixed(self.tracked_state_digest.as_bytes())?;
        encoder.put_fixed(self.previous_checkpoint_hash.as_bytes())?;
        encoder.put_u64(self.installation_storage_commit_sequence)?;
        encoder.put_u64(self.installation_manifest_sequence)?;
        Ok(encoder.finish())
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, StorageError> {
        if decoder.u16()? != 1 {
            return Err(StorageError::UnsupportedVersion);
        }
        let value = Self {
            database_instance_id: DatabaseId::from_bytes(decoder.array()?),
            cut_storage_commit_sequence: decoder.u64()?,
            cut_manifest_sequence: decoder.u64()?,
            cut_state_generation: decoder.u64()?,
            cut_manifest_hash: StorageDigest::from_bytes(decoder.array()?),
            tracked_record_count: decoder.u64()?,
            tracked_state_digest: StorageDigest::from_bytes(decoder.array()?),
            previous_checkpoint_hash: StorageDigest::from_bytes(decoder.array()?),
            installation_storage_commit_sequence: decoder.u64()?,
            installation_manifest_sequence: decoder.u64()?,
        };
        value.validate()?;
        Ok(value)
    }
}

/// A checkpoint and its hash.
pub struct IntegrityCheckpoint {
    tbs: IntegrityCheckpointTbs,
    checkpoint_hash: StorageDigest,
}

impl IntegrityCheckpoint {
    /// Hashes the content of a checkpoint.
    pub fn new(tbs: IntegrityCheckpointTbs) -> Result<Self, StorageError> {
        let checkpoint_hash = integrity_checkpoint_hash(&tbs.encode()?)?;
        Ok(Self {
            tbs,
            checkpoint_hash,
        })
    }

    /// Reads a checkpoint and compares its hash.
    pub fn decode(encoded: &[u8]) -> Result<Self, StorageError> {
        let mut decoder = Decoder::new(encoded);
        let checkpoint = Self::new(IntegrityCheckpointTbs::decode(&mut decoder)?)?;
        let hash = StorageDigest::from_bytes(decoder.array()?);
        decoder.finish()?;
        if checkpoint.checkpoint_hash == hash {
            Ok(checkpoint)
        } else {
            Err(StorageError::AuthenticationFailed)
        }
    }

    /// Writes the checkpoint.
    pub fn encode(&self) -> Result<Vec<u8>, StorageError> {
        let mut encoder =
            Encoder::with_capacity(INTEGRITY_CHECKPOINT_BYTES, INTEGRITY_CHECKPOINT_BYTES)?;
        encoder.put_fixed(&self.tbs.encode()?)?;
        encoder.put_fixed(self.checkpoint_hash.as_bytes())?;
        Ok(encoder.finish())
    }

    /// Returns the hash.
    #[must_use]
    pub const fn checkpoint_hash(&self) -> StorageDigest {
        self.checkpoint_hash
    }

    /// Returns the content.
    #[must_use]
    pub const fn tbs(&self) -> &IntegrityCheckpointTbs {
        &self.tbs
    }
}

/// Returns the hash of one tracked row. The digest of a checkpoint is made of these hashes, in the
/// order of table and key.
pub(crate) fn tracked_row_hash(
    table: TableId,
    stored_key: &StoredKey,
    record_schema: u32,
    sealed_record_id: StorageDigest,
) -> Result<StorageDigest, StorageError> {
    let mut encoder =
        Encoder::with_capacity(TRACKED_ROW_BYTES, TRACKED_ROW_BYTES + MAX_STORED_KEY_BYTES)?;
    encoder.put_u16(table.as_u16())?;
    encoder.put_vector_u32(stored_key.as_bytes())?;
    encoder.put_u32(record_schema)?;
    encoder.put_fixed(sealed_record_id.as_bytes())?;
    tracked_record_commitment(&encoder.finish()).map_err(StorageError::from)
}

/// What a row counts besides its key and its sealed record: the number of its table (2) and the
/// lengths of both (4 each).
pub(crate) const ROW_OVERHEAD_BYTES: usize = 10;

/// What a row takes in a backup besides what it counts in the database: the length of its frame
/// (4) and the version of its content (4).
pub(crate) const BACKUP_ROW_OVERHEAD_BYTES: u64 = 8;

/// Returns what a row counts against the limit of the database.
pub fn logical_record_charge(
    stored_key_bytes: usize,
    sealed_record_bytes: usize,
) -> Result<u64, StorageError> {
    if stored_key_bytes == 0
        || stored_key_bytes > MAX_STORED_KEY_BYTES
        || !(crate::MIN_SEALED_RECORD_BYTES..=MAX_SEALED_RECORD_BYTES)
            .contains(&sealed_record_bytes)
    {
        return Err(StorageError::LimitExceeded);
    }
    let total = ROW_OVERHEAD_BYTES
        .checked_add(stored_key_bytes)
        .and_then(|value| value.checked_add(sealed_record_bytes))
        .ok_or(StorageError::Overflow)?;
    u64::try_from(total).map_err(|_| StorageError::Overflow)
}

/// Returns the bytes that a row takes in a backup, given what it counts in the database.
pub(crate) fn backup_charge(logical_charge: u64) -> Result<u64, StorageError> {
    logical_charge
        .checked_add(BACKUP_ROW_OVERHEAD_BYTES)
        .ok_or(StorageError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> StorageDigest {
        StorageDigest::from_bytes([byte; 32])
    }

    fn stored_key(byte: u8) -> Result<StoredKey, StorageError> {
        StoredKey::new(vec![byte])
    }

    fn mutation(byte: u8) -> Result<IntegrityRecordMutation, StorageError> {
        IntegrityRecordMutation::new(
            TableId::Account,
            stored_key(byte)?,
            IntegrityRecordVersion::Absent,
            IntegrityRecordVersion::Present {
                record_schema: 1,
                sealed_record_id: digest(byte),
            },
        )
    }

    fn manifest_tbs(
        mutations: Vec<IntegrityRecordMutation>,
    ) -> Result<IntegrityManifestTbs, StorageError> {
        IntegrityManifestTbs::new(
            DatabaseId::from_bytes([1; 16]),
            1,
            1,
            0,
            1,
            digest(2),
            mutations,
        )
    }

    fn checkpoint_tbs() -> IntegrityCheckpointTbs {
        IntegrityCheckpointTbs {
            database_instance_id: DatabaseId::from_bytes([3; 16]),
            cut_storage_commit_sequence: 2,
            cut_manifest_sequence: 2,
            cut_state_generation: 2,
            cut_manifest_hash: digest(4),
            tracked_record_count: 1,
            tracked_state_digest: digest(5),
            previous_checkpoint_hash: digest(6),
            installation_storage_commit_sequence: 3,
            installation_manifest_sequence: 2,
        }
    }

    #[test]
    fn a_record_version_has_a_schema_and_one_encoding() -> Result<(), StorageError> {
        let mut encoder = Encoder::with_capacity(38, 38)?;
        assert_eq!(
            IntegrityRecordVersion::Present {
                record_schema: 0,
                sealed_record_id: digest(1),
            }
            .encode(&mut encoder),
            Err(StorageError::InvalidEncoding)
        );

        for (presence, schema, identifier) in [
            (0_u16, 1_u32, Vec::new()),
            (1, 0, vec![0; 32]),
            (1, 1, vec![0; 31]),
            (2, 1, vec![0; 32]),
        ] {
            let mut encoder = Encoder::with_capacity(42, 42)?;
            encoder.put_u16(presence)?;
            encoder.put_u32(schema)?;
            encoder.put_vector_u32(&identifier)?;
            assert_eq!(
                IntegrityRecordVersion::decode(&mut Decoder::new(&encoder.finish())),
                Err(StorageError::InvalidEncoding)
            );
        }
        Ok(())
    }

    #[test]
    fn a_manifest_names_between_one_row_and_the_maximum_each_once() -> Result<(), StorageError> {
        let valid = mutation(1)?;
        assert!(matches!(
            IntegrityManifestTbs::new(
                DatabaseId::from_bytes([1; 16]),
                0,
                1,
                0,
                1,
                digest(2),
                vec![valid.clone()],
            ),
            Err(StorageError::InvalidEncoding)
        ));
        let many = |count: usize| {
            let rows = (0..count).map(|number| {
                let key = StoredKey::new(number.to_be_bytes().to_vec())?;
                let after = IntegrityRecordVersion::Present {
                    record_schema: 1,
                    sealed_record_id: digest(1),
                };
                let before = IntegrityRecordVersion::Absent;
                IntegrityRecordMutation::new(TableId::Account, key, before, after)
            });
            rows.collect::<Result<Vec<_>, _>>()
        };
        assert!(manifest_tbs(many(MAX_TRACKED_MUTATIONS)?).is_ok());
        for mutations in [
            Vec::new(),
            many(MAX_TRACKED_MUTATIONS + 1)?,
            vec![valid.clone(), valid],
        ] {
            assert!(matches!(
                manifest_tbs(mutations),
                Err(StorageError::InvalidEncoding)
            ));
        }
        Ok(())
    }

    #[test]
    fn a_manifest_with_a_wrong_count_version_or_hash_is_refused() -> Result<(), StorageError> {
        let manifest = IntegrityManifest::new(manifest_tbs(vec![mutation(1)?])?)?;
        let encoded = manifest.encode()?;
        let count_offset = 82;

        for count in [0_u32, (MAX_TRACKED_MUTATIONS as u32) + 1] {
            let mut candidate = encoded.clone();
            candidate
                .get_mut(count_offset..count_offset + 4)
                .ok_or(StorageError::InvalidEncoding)?
                .copy_from_slice(&count.to_be_bytes());
            assert!(matches!(
                IntegrityManifest::decode(&candidate),
                Err(StorageError::InvalidEncoding)
            ));
        }
        let mut wrong_version = encoded.clone();
        wrong_version
            .get_mut(..2)
            .ok_or(StorageError::InvalidEncoding)?
            .copy_from_slice(&2_u16.to_be_bytes());
        assert!(matches!(
            IntegrityManifest::decode(&wrong_version),
            Err(StorageError::UnsupportedVersion)
        ));
        let mut wrong_hash = encoded;
        let last = wrong_hash.last_mut().ok_or(StorageError::InvalidEncoding)?;
        *last ^= 1;
        assert!(matches!(
            IntegrityManifest::decode(&wrong_hash),
            Err(StorageError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn the_rows_of_a_manifest_are_stored_in_order() -> Result<(), StorageError> {
        let mut tbs = manifest_tbs(vec![mutation(2)?, mutation(1)?])?;
        let keys = tbs.mutations().iter().map(|row| row.stored_key.as_bytes());
        assert_eq!(keys.collect::<Vec<_>>(), [[1], [2]]);
        tbs.mutations.reverse();
        let out_of_order = IntegrityManifest::new(tbs)?.encode()?;
        assert!(matches!(
            IntegrityManifest::decode(&out_of_order),
            Err(StorageError::InvalidEncoding)
        ));
        Ok(())
    }

    #[test]
    fn a_checkpoint_is_not_installed_before_its_cut() {
        let mut candidate = checkpoint_tbs();
        assert_eq!(candidate.validate(), Ok(()));
        candidate.installation_manifest_sequence = candidate.cut_manifest_sequence - 1;
        assert_eq!(candidate.validate(), Err(StorageError::StaleState));
    }

    #[test]
    fn a_checkpoint_with_a_wrong_version_length_or_hash_is_refused() -> Result<(), StorageError> {
        let checkpoint = IntegrityCheckpoint::new(checkpoint_tbs())?;
        let encoded = checkpoint.encode()?;

        let truncated_length = encoded
            .len()
            .checked_sub(1)
            .ok_or(StorageError::InvalidEncoding)?;
        let truncated = encoded
            .get(..truncated_length)
            .ok_or(StorageError::InvalidEncoding)?;
        assert!(matches!(
            IntegrityCheckpoint::decode(truncated),
            Err(StorageError::InvalidEncoding)
        ));
        let mut wrong_version = encoded.clone();
        wrong_version
            .get_mut(..2)
            .ok_or(StorageError::InvalidEncoding)?
            .copy_from_slice(&2_u16.to_be_bytes());
        assert!(matches!(
            IntegrityCheckpoint::decode(&wrong_version),
            Err(StorageError::UnsupportedVersion)
        ));
        let mut wrong_hash = encoded;
        let last = wrong_hash.last_mut().ok_or(StorageError::InvalidEncoding)?;
        *last ^= 1;
        assert!(matches!(
            IntegrityCheckpoint::decode(&wrong_hash),
            Err(StorageError::AuthenticationFailed)
        ));
        Ok(())
    }
}
