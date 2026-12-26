//! A backup while the relay goes on working.
//!
//! The storage owner makes it slice by slice and serves everything else in between. One read
//! transaction holds the state of the database at the beginning, so what is stored meanwhile is not
//! in the backup. It goes through these phases:
//!
//! 1. *Accounting*: every row is opened and checked as a start does it. Its size is counted, and
//!    what it names goes into a scratch. In the end the sums have to be those of the database, and
//!    the length of the backup is known.
//! 2. *Resolving*: everything that a row names has to be there.
//! 3. *Admitting*: the backup gets a temporary file, if its disk has room for all of it.
//! 4. *Copying*: the rows are written to the file as they are, sealed.
//! 5. *Sealing*: the signature is written.
//! 6. *Verifying*: the file is read again and checked as a restore does it.
//! 7. *Publishing*: the file gets its name.
//!
//! A backup that fails leaves no file behind, and nothing changes in the database.

use std::fs::File;
use std::io::{Seek as _, SeekFrom};

use agenc_relay_crypto::SigningKey;

use super::StorageEngine;
use super::scan::{record_references, validate_recovered_domain_record, verify_hashed_key};
use crate::backup::{
    BACKUP_FIXED_STREAM_BYTES, BackupRecordVerification, BackupStreamVerifier, backup_record_charge,
};
use crate::redb_store::{ReferenceScratch, SnapshotScan};
use crate::{
    BackupDestination, BackupHeader, BackupOutput, BackupReceipt, BackupRecord, BackupStreamWriter,
    BackupTrustKey, NonceReservationState, StateMetaTbs, StorageError, StorageFaultBoundary,
    StorageFaultSite, StoredKey, TableId,
};

/// A slice covers this many rows, or as many as reach these bytes.
pub(crate) const BACKUP_SLICE_RECORDS: usize = 4_096;
pub(crate) const BACKUP_SLICE_BYTES: usize = 16_777_216;

/// A backup that is being made.
pub(crate) struct BackupJob {
    destination: Option<BackupDestination>,
    signing_key: SigningKey,
    header: BackupHeader,
    expected_state_meta: StateMetaTbs,
    maximum_bytes: u64,
    expected_stream_bytes: Option<u64>,
    scan: SnapshotScan,
    slice_records: usize,
    slice_bytes: usize,
    phase: BackupPhase,
}

enum BackupPhase {
    Accounting(Box<Accounting>),
    Resolving(Resolving),
    Admitting,
    Copying(Copying),
    Sealing(Copying),
    Verifying(Box<Verifying>),
    Publishing(Publishing),
    Finished,
}

#[cfg(test)]
impl BackupPhase {
    const fn name(&self) -> &'static str {
        match self {
            Self::Accounting(_) => "accounting",
            Self::Resolving(_) => "resolving",
            Self::Admitting => "admitting",
            Self::Copying(_) => "copying",
            Self::Sealing(_) => "sealing",
            Self::Verifying(_) => "verifying",
            Self::Publishing(_) => "publishing",
            Self::Finished => "finished",
        }
    }
}

struct Accounting {
    scratch: ReferenceScratch<'static>,
    verification: BackupRecordVerification,
    stream_bytes: u64,
}

struct Resolving {
    scratch: ReferenceScratch<'static>,
    next_reference: u64,
}

struct Copying {
    writer: BackupStreamWriter<File>,
    output: BackupOutput,
}

struct Verifying {
    output: BackupOutput,
    receipt: BackupReceipt,
    verifier: BackupStreamVerifier<File>,
}

struct Publishing {
    output: BackupOutput,
    receipt: BackupReceipt,
}

impl StorageEngine {
    /// Begins a backup of the present state. That takes the same short time however large the
    /// database is. Only one backup or checkpoint can read the database at a time.
    ///
    /// If a start had no room for all its checks, the backup does not make up for them. It checks
    /// all rows itself, but not that the manifests lead to them. A restore does that.
    pub(crate) fn start_backup(
        &mut self,
        destination: BackupDestination,
        signing_key: SigningKey,
        created_at: u64,
        backup_id: [u8; 16],
    ) -> Result<(), StorageError> {
        if self.backup_job.is_some() || self.checkpoint_is_scanning() {
            return Err(StorageError::QueueFull);
        }
        self.store.validate_inventory()?;
        self.store.validate_meta_membership()?;
        let reservation = NonceReservationState::decode_and_verify(
            &self.reservation.encode()?,
            &self.integrity_keys,
        )?;
        let header = BackupHeader::new(
            self.header,
            reservation,
            created_at,
            backup_id,
            signing_key.public_key().fingerprint(),
        )?;
        let verification = BackupRecordVerification::new(&header, &self.guard_root_key)?;
        let scan = self
            .store
            .snapshot_scan(self.state_meta.tbs().checkpoint_manifest_sequence)?;
        self.backup_job = Some(BackupJob {
            destination: Some(destination),
            signing_key,
            header,
            expected_state_meta: *self.state_meta.tbs(),
            maximum_bytes: self.limits.backup_max_bytes,
            expected_stream_bytes: None,
            scan,
            slice_records: BACKUP_SLICE_RECORDS,
            slice_bytes: BACKUP_SLICE_BYTES,
            phase: BackupPhase::Accounting(Box::new(Accounting {
                // It may use the reserve of the disk, so that a relay that refuses every change
                // because its disk is full can still be saved to another one. It is gone before the
                // backup takes any room.
                scratch: ReferenceScratch::create(
                    self.state_directory.scratch_location()?,
                    &|| Ok(()),
                )?,
                verification,
                stream_bytes: BACKUP_FIXED_STREAM_BYTES,
            })),
        });
        Ok(())
    }

    pub(crate) fn backup_is_active(&self) -> bool {
        self.backup_job.is_some()
    }

    /// Works on the next slice. Returns the receipt when the backup is complete. After an error the
    /// backup is over and its files are gone.
    pub(crate) fn service_backup(&mut self) -> Result<Option<BackupReceipt>, StorageError> {
        let mut job = self.backup_job.take().ok_or(StorageError::StaleState)?;
        let receipt = job.service(self)?;
        if receipt.is_none() {
            self.backup_job = Some(job);
        }
        Ok(receipt)
    }

    /// Ends a backup that is not complete, and removes its files.
    pub(crate) fn abandon_backup(&mut self) {
        self.backup_job = None;
    }
}

#[cfg(test)]
impl StorageEngine {
    pub(crate) fn backup_phase(&self) -> Option<&'static str> {
        self.backup_job.as_ref().map(|job| job.phase.name())
    }

    /// Makes the slices smaller, so that a few rows need several of them.
    pub(crate) fn set_backup_slice_budget(
        &mut self,
        records: usize,
        bytes: usize,
    ) -> Result<(), StorageError> {
        let job = self.backup_job.as_mut().ok_or(StorageError::StaleState)?;
        job.slice_records = records;
        job.slice_bytes = bytes;
        Ok(())
    }

    /// Lowers the limit for the length, so that a few rows exceed it.
    pub(crate) fn set_backup_maximum_bytes(&mut self, bytes: u64) -> Result<(), StorageError> {
        let job = self.backup_job.as_mut().ok_or(StorageError::StaleState)?;
        job.maximum_bytes = bytes;
        Ok(())
    }
}

impl BackupJob {
    /// The limit at the beginning. A later change of the limits does not count for this backup.
    #[cfg(test)]
    pub(super) const fn maximum_bytes(&self) -> u64 {
        self.maximum_bytes
    }

    fn service(&mut self, engine: &StorageEngine) -> Result<Option<BackupReceipt>, StorageError> {
        let phase = std::mem::replace(&mut self.phase, BackupPhase::Finished);
        let (next, receipt) = match phase {
            BackupPhase::Accounting(state) => (self.account(engine, state)?, None),
            BackupPhase::Resolving(state) => (self.resolve(state)?, None),
            BackupPhase::Admitting => (self.admit(engine)?, None),
            BackupPhase::Copying(state) => (self.copy(engine, state)?, None),
            BackupPhase::Sealing(state) => (self.seal(engine, state)?, None),
            BackupPhase::Verifying(state) => (self.verify(engine, state)?, None),
            BackupPhase::Publishing(state) => {
                state.output.publish()?;
                (BackupPhase::Finished, Some(state.receipt))
            }
            BackupPhase::Finished => return Err(StorageError::StaleState),
        };
        self.phase = next;
        Ok(receipt)
    }

    fn account(
        &mut self,
        engine: &StorageEngine,
        mut state: Box<Accounting>,
    ) -> Result<BackupPhase, StorageError> {
        let slice = self
            .scan
            .next_all_slice(self.slice_records, self.slice_bytes)?;
        let faults = engine.state_directory.faults();
        let mut references = state.scratch.begin();
        for (table, key, sealed_record) in slice.rows {
            faults.check(StorageFaultSite::BackupRecord, StorageFaultBoundary::Before)?;
            let record = source_record(table, key, sealed_record)?;
            let plaintext = state.verification.observe(&engine.master_key, &record)?;
            let plaintext = plaintext.expose_for_storage_codec();
            validate_domain_row(engine, &record, plaintext)?;
            if table.is_integrity_tracked() {
                let targets = record_references(table, record.stored_key(), plaintext)?;
                references.insert(table, record.stored_key(), &targets)?;
            }
            state.stream_bytes = state
                .stream_bytes
                .checked_add(backup_record_charge(
                    record.stored_key().as_bytes().len(),
                    record.sealed_record().len(),
                )?)
                .ok_or(StorageError::Overflow)?;
            if state.stream_bytes > self.maximum_bytes {
                return Err(StorageError::LimitExceeded);
            }
            faults.check(StorageFaultSite::BackupRecord, StorageFaultBoundary::After)?;
        }
        references.finish()?;
        if !slice.complete {
            return Ok(BackupPhase::Accounting(state));
        }
        let (_logical_database_bytes, state_meta) =
            state.verification.finish(state.stream_bytes)?;
        if state_meta.tbs() != &self.expected_state_meta {
            return Err(StorageError::StaleState);
        }
        self.expected_stream_bytes = Some(state.stream_bytes);
        self.scan.reset();
        Ok(BackupPhase::Resolving(Resolving {
            scratch: state.scratch,
            next_reference: 0,
        }))
    }

    fn resolve(&self, state: Resolving) -> Result<BackupPhase, StorageError> {
        let Resolving {
            scratch,
            next_reference,
        } = state;
        let next_reference = scratch.validate_slice(next_reference, self.slice_records)?;
        Ok(match next_reference {
            Some(next_reference) => BackupPhase::Resolving(Resolving {
                scratch,
                next_reference,
            }),
            None => BackupPhase::Admitting,
        })
    }

    /// Makes the temporary file, checks that its disk has room for the backup, and writes the
    /// beginning.
    fn admit(&mut self, engine: &StorageEngine) -> Result<BackupPhase, StorageError> {
        let expected = self.expected_stream_bytes.ok_or(StorageError::StaleState)?;
        let destination = self.destination.take().ok_or(StorageError::StaleState)?;
        let output = BackupOutput::create(destination, engine.state_directory.faults())?;
        output.require_room(expected, &engine.limits)?;
        let writer_file = output
            .file()
            .try_clone()
            .map_err(crate::filesystem_rejected)?;
        let writer = BackupStreamWriter::start(writer_file, &self.header, expected)?;
        Ok(BackupPhase::Copying(Copying { writer, output }))
    }

    fn copy(
        &mut self,
        engine: &StorageEngine,
        mut state: Copying,
    ) -> Result<BackupPhase, StorageError> {
        let slice = self
            .scan
            .next_all_slice(self.slice_records, self.slice_bytes)?;
        let faults = engine.state_directory.faults();
        for (table, key, sealed_record) in slice.rows {
            faults.check(StorageFaultSite::BackupRecord, StorageFaultBoundary::Before)?;
            state
                .writer
                .write_record(&source_record(table, key, sealed_record)?)?;
            faults.check(StorageFaultSite::BackupRecord, StorageFaultBoundary::After)?;
        }
        // Batches are served between two slices. To flush a large backup as a whole would hold them
        // up for as long as a slow disk needs for it.
        state.output.sync()?;
        if slice.complete {
            Ok(BackupPhase::Sealing(state))
        } else {
            Ok(BackupPhase::Copying(state))
        }
    }

    /// Writes the signature and begins to read the file again.
    fn seal(
        &mut self,
        engine: &StorageEngine,
        state: Copying,
    ) -> Result<BackupPhase, StorageError> {
        let expected = self.expected_stream_bytes.ok_or(StorageError::StaleState)?;
        let (writer_file, receipt) = state.writer.finish(&self.signing_key)?;
        drop(writer_file);
        let output = state.output;
        let actual_bytes = output
            .file()
            .metadata()
            .map_err(crate::filesystem_rejected)?
            .len();
        if actual_bytes != expected || receipt.stream_bytes != expected {
            return Err(StorageError::StaleState);
        }
        let mut reader = output
            .file()
            .try_clone()
            .map_err(crate::filesystem_rejected)?;
        reader
            .seek(SeekFrom::Start(0))
            .map_err(crate::filesystem_rejected)?;
        let trusted = BackupTrustKey::new(self.header.signing_key(), 0, u64::MAX)?;
        let verifier = BackupStreamVerifier::start(
            reader,
            &engine.guard_root_key,
            &[trusted],
            self.maximum_bytes,
        )?;
        Ok(BackupPhase::Verifying(Box::new(Verifying {
            output,
            receipt,
            verifier,
        })))
    }

    fn verify(
        &mut self,
        engine: &StorageEngine,
        mut state: Box<Verifying>,
    ) -> Result<BackupPhase, StorageError> {
        let complete = state.verifier.step(
            &engine.master_key,
            &engine.state_directory.faults(),
            self.slice_records,
            self.slice_bytes,
        )?;
        if !complete {
            return Ok(BackupPhase::Verifying(state));
        }
        let verified = state.verifier.finish()?;
        if (
            verified.receipt,
            verified.state_meta.tbs(),
            verified.header.encode()?,
        ) != (
            state.receipt,
            &self.expected_state_meta,
            self.header.encode()?,
        ) {
            return Err(StorageError::AuthenticationFailed);
        }
        Ok(BackupPhase::Publishing(Publishing {
            output: state.output,
            receipt: state.receipt,
        }))
    }
}

/// Makes a record of the backup from a row of the database.
fn source_record(
    table: TableId,
    key: Vec<u8>,
    sealed_record: Vec<u8>,
) -> Result<BackupRecord, StorageError> {
    let stored_key = StoredKey::new(key)?;
    let record_schema =
        crate::validate_sealed_record(table, &stored_key, &sealed_record)?.record_schema();
    BackupRecord::new(table, stored_key, record_schema, sealed_record)
}

/// Checks what a start checks in a row of its own: what it may and must name, and its key if that is
/// a hash of the content.
fn validate_domain_row(
    engine: &StorageEngine,
    record: &BackupRecord,
    plaintext: &[u8],
) -> Result<(), StorageError> {
    if crate::table_schema(record.table()).codec() != crate::RecordCodecKind::Domain {
        return Ok(());
    }
    let value = crate::PersistentRecordValue::decode(record.table(), plaintext)?;
    validate_recovered_domain_record(record.table(), &value)?;
    verify_hashed_key(record.stored_key(), &value, &engine.seal_context()?)
}

#[cfg(test)]
#[path = "backup_job/tests/phases.rs"]
mod phase_tests;
