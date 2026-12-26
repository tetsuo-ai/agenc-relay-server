//! The file of a database for tests: it fails where they want it to.

use std::fs::File;
use std::io::Error as IoError;
use std::os::unix::fs::FileExt as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use redb::StorageBackend;

#[cfg(test)]
use crate::disk_log::DiskEvent;
use crate::{StorageFaultBoundary, StorageFaultInjector, StorageFaultSite};

#[derive(Debug)]
pub(super) struct FaultingFileBackend {
    file: File,
    faults: StorageFaultInjector,
    /// Whether a transaction is being published. A flush at another time belongs to an opening, a
    /// longer file, the freed pages or a close.
    publishing: Arc<AtomicBool>,
}

impl FaultingFileBackend {
    pub(super) fn new(
        file: File,
        faults: StorageFaultInjector,
        publishing: Arc<AtomicBool>,
    ) -> Self {
        Self {
            file,
            faults,
            publishing,
        }
    }

    fn inject(
        &self,
        site: StorageFaultSite,
        boundary: StorageFaultBoundary,
    ) -> Result<(), IoError> {
        self.faults
            .check(site, boundary)
            .map_err(|_| IoError::other("injected storage fault"))
    }
}

impl StorageBackend for FaultingFileBackend {
    fn len(&self) -> Result<u64, IoError> {
        self.file.metadata().map(|metadata| metadata.len())
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), IoError> {
        self.inject(StorageFaultSite::RecordRead, StorageFaultBoundary::Before)?;
        self.file.read_exact_at(out, offset)?;
        self.inject(StorageFaultSite::RecordRead, StorageFaultBoundary::After)
    }

    fn set_len(&self, len: u64) -> Result<(), IoError> {
        self.inject(StorageFaultSite::Allocation, StorageFaultBoundary::Before)?;
        self.file.set_len(len)?;
        #[cfg(test)]
        self.faults.record(|| DiskEvent::SetLength(len));
        self.inject(StorageFaultSite::Allocation, StorageFaultBoundary::After)
    }

    fn sync_data(&self) -> Result<(), IoError> {
        let publishes = self.publishing.load(Ordering::Acquire);
        if publishes {
            self.inject(
                StorageFaultSite::TransactionFlush,
                StorageFaultBoundary::Before,
            )?;
        }
        self.inject(StorageFaultSite::DatabaseSync, StorageFaultBoundary::Before)?;
        self.file.sync_data()?;
        #[cfg(test)]
        self.faults.record(|| DiskEvent::Flush);
        self.inject(StorageFaultSite::DatabaseSync, StorageFaultBoundary::After)?;
        if publishes {
            self.inject(
                StorageFaultSite::TransactionFlush,
                StorageFaultBoundary::After,
            )?;
        }
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), IoError> {
        self.inject(StorageFaultSite::RecordWrite, StorageFaultBoundary::Before)?;
        self.file.write_all_at(data, offset)?;
        #[cfg(test)]
        self.faults
            .record(|| DiskEvent::Write(offset, data.to_vec()));
        self.inject(StorageFaultSite::RecordWrite, StorageFaultBoundary::After)
    }
}
