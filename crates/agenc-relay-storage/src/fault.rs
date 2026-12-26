//! Deterministic fault schedules over every logical storage boundary, for tests.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(test)]
use crate::disk_log::{DiskEvent, DiskLog};
use crate::{FilesystemCapacity, StorageError, StorageError::DatabaseRejected};

/// Closed logical storage boundary registry exercised by the fault tests.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[repr(u16)]
pub enum StorageFaultSite {
    /// Source or database record read.
    RecordRead = 1,
    /// Record insertion, replacement, or deletion.
    RecordWrite = 2,
    /// Bounded allocation or reserve.
    Allocation = 3,
    /// redb write-transaction creation.
    TransactionBegin = 4,
    /// Flush that publishes a transaction.
    TransactionFlush = 5,
    /// Every database file sync, inside a commit or not (creation, open, repair, shutdown).
    DatabaseSync = 6,
    /// Guard temporary-file creation.
    GuardTemporaryCreate = 7,
    /// Guard temporary-file write.
    GuardWrite = 8,
    /// Guard temporary-file sync.
    GuardFileSync = 9,
    /// Guard atomic rename.
    GuardRename = 10,
    /// Guard parent-directory sync.
    GuardDirectorySync = 11,
    /// Reserved 192-bit nonce draw.
    NonceDraw = 12,
    /// The rows of a batch, from sealing them to the end of their commit.
    Batch = 13,
    /// Bounded checkpoint snapshot slice.
    CheckpointScan = 14,
    /// Checkpoint control transaction.
    CheckpointInstall = 15,
    /// Checkpoint manifest/ancestor pruning.
    CheckpointPrune = 16,
    /// Transaction that copies rows into the target of a restore.
    ConstructionBatch = 17,
    /// Transaction that ends a restore: the marker is replaced by the finished operation.
    ConstructionCompletion = 18,
    /// Backup input record.
    BackupRecord = 19,
    /// Backup file sync.
    BackupFileSync = 20,
    /// Backup no-replace rename.
    BackupRename = 21,
    /// Backup parent-directory sync.
    BackupDirectorySync = 22,
    /// Login-index rotation start.
    LoginIndexRotationStart = 23,
    /// Login-index rotation finish.
    LoginIndexRotationFinish = 24,
    /// Exclusive writer-lock acquisition.
    WriterLock = 25,
    /// Exact free-space sample/admission.
    CapacityAdmission = 26,
    /// Rename that installs the directory of a finished restore.
    ConstructionDirectoryRename = 27,
}

impl StorageFaultSite {
    /// Returns every site in numeric order.
    #[must_use]
    pub const fn all() -> [Self; 27] {
        [
            Self::RecordRead,
            Self::RecordWrite,
            Self::Allocation,
            Self::TransactionBegin,
            Self::TransactionFlush,
            Self::DatabaseSync,
            Self::GuardTemporaryCreate,
            Self::GuardWrite,
            Self::GuardFileSync,
            Self::GuardRename,
            Self::GuardDirectorySync,
            Self::NonceDraw,
            Self::Batch,
            Self::CheckpointScan,
            Self::CheckpointInstall,
            Self::CheckpointPrune,
            Self::ConstructionBatch,
            Self::ConstructionCompletion,
            Self::BackupRecord,
            Self::BackupFileSync,
            Self::BackupRename,
            Self::BackupDirectorySync,
            Self::LoginIndexRotationStart,
            Self::LoginIndexRotationFinish,
            Self::WriterLock,
            Self::CapacityAdmission,
            Self::ConstructionDirectoryRename,
        ]
    }
}

/// Failure immediately before or immediately after one logical boundary.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum StorageFaultBoundary {
    /// Fail before the boundary can change state.
    Before,
    /// Fail after the boundary may have changed state.
    After,
}

/// One deterministic fault case.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StorageFaultCase {
    /// Logical injection site.
    pub site: StorageFaultSite,
    /// Before/after side of the site.
    pub boundary: StorageFaultBoundary,
}

impl StorageFaultCase {
    /// Returns the complete before/after matrix in stable order.
    pub fn all() -> Result<Vec<Self>, StorageError> {
        let sites = StorageFaultSite::all();
        let capacity = sites.len().checked_mul(2).ok_or(StorageError::Overflow)?;
        let mut cases = Vec::new();
        cases
            .try_reserve_exact(capacity)
            .map_err(|_| StorageError::AllocationFailed)?;
        for site in sites {
            cases.push(Self {
                site,
                boundary: StorageFaultBoundary::Before,
            });
            cases.push(Self {
                site,
                boundary: StorageFaultBoundary::After,
            });
        }
        Ok(cases)
    }
}

/// The faults of one case, of which several threads each take the next one.
#[cfg(test)]
struct Campaign {
    case: StorageFaultCase,
    begun: AtomicU64,
    stops: AtomicU64,
    is_over: AtomicBool,
}

/// Stops some work at every occurrence of every fault, and returns how often each one has occurred.
/// `stop` lets the work begin anew and fail at the occurrence with this number, the first one is 1.
/// It returns `false` if the work was over before.
#[cfg(test)]
pub(crate) fn stop_everywhere(
    stop: impl Fn(StorageFaultCase, u64) -> Result<bool, StorageError> + Sync,
) -> Result<Vec<(StorageFaultCase, u64)>, StorageError> {
    /// Each of them has some ten files open, and a process may often have only 1,024.
    const WORKERS: usize = 32;
    let campaigns = StorageFaultCase::all()?.into_iter().map(|case| Campaign {
        case,
        begun: AtomicU64::new(0),
        stops: AtomicU64::new(0),
        is_over: AtomicBool::new(false),
    });
    let campaigns: Vec<_> = campaigns.collect();
    let work = |first: usize| -> Result<(), StorageError> {
        for campaign in campaigns.iter().cycle().skip(first).take(campaigns.len()) {
            while !campaign.is_over.load(Ordering::Relaxed) {
                let occurrence = campaign.begun.fetch_add(1, Ordering::Relaxed) + 1;
                if stop(campaign.case, occurrence)? {
                    campaign.stops.fetch_add(1, Ordering::Relaxed);
                } else {
                    campaign.is_over.store(true, Ordering::Relaxed);
                }
            }
        }
        Ok(())
    };
    let work = &work;
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|first| scope.spawn(move || work(first)))
            .collect();
        workers
            .into_iter()
            .try_for_each(|worker| worker.join().map_err(|_panic| StorageError::StaleState)?)
    })?;
    let stops = campaigns.into_iter();
    Ok(stops
        .map(|campaign| (campaign.case, campaign.stops.into_inner()))
        .collect())
}

/// The one fault that an injector raises.
#[derive(Debug)]
struct StorageFaultSchedule {
    case: StorageFaultCase,
    occurrence: u64,
    observed: u64,
    fired: bool,
}

impl StorageFaultSchedule {
    /// Fails exactly once, when the configured occurrence is reached.
    fn check(
        &mut self,
        site: StorageFaultSite,
        boundary: StorageFaultBoundary,
    ) -> Result<(), StorageError> {
        if self.fired || self.case.site != site || self.case.boundary != boundary {
            return Ok(());
        }
        self.observed = self.observed.checked_add(1).ok_or(StorageError::Overflow)?;
        if self.observed != self.occurrence {
            return Ok(());
        }
        self.fired = true;
        Err(DatabaseRejected)
    }
}

/// Cloneable fault handle shared by the real database and filesystem adapters.
///
/// Normal storage opens use [`Self::disabled`]. Fault tests use one shared handle so a selected occurrence is counted across every adapter involved in the
/// storage operation.
///
/// An enabled handle exists for the test suites only. The daemon must never construct one: an armed schedule turns one real boundary into an injected
/// failure, and the fault-labeled file backend it selects is not the production backend.
#[derive(Clone, Debug, Default)]
pub struct StorageFaultInjector {
    schedule: Option<Arc<Mutex<StorageFaultSchedule>>>,
    growth_cap: Option<u64>,
    capacity_headroom: Option<Arc<AtomicU64>>,
    checkpoint_manifests: Option<u64>,
    checkpoint_scan_held: Option<Arc<AtomicBool>>,
    #[cfg(test)]
    disk_log: Option<DiskLog>,
}

impl StorageFaultInjector {
    /// Creates the no-fault production controller.
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            schedule: None,
            growth_cap: None,
            capacity_headroom: None,
            checkpoint_manifests: None,
            checkpoint_scan_held: None,
            #[cfg(test)]
            disk_log: None,
        }
    }

    /// Fails at the nonzero `occurrence` of one exact site and boundary.
    pub fn new(case: StorageFaultCase, occurrence: u64) -> Result<Self, StorageError> {
        if occurrence == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        Ok(Self {
            schedule: Some(Arc::new(Mutex::new(StorageFaultSchedule {
                case,
                occurrence,
                observed: 0,
                fired: false,
            }))),
            growth_cap: None,
            capacity_headroom: None,
            checkpoint_manifests: None,
            checkpoint_scan_held: None,
            #[cfg(test)]
            disk_log: None,
        })
    }

    /// Notes in `log` what is done to the files of the database, and fails nowhere.
    #[cfg(test)]
    pub(crate) fn recording(log: DiskLog) -> Self {
        Self {
            disk_log: Some(log),
            ..Self::disabled()
        }
    }

    /// Notes a change of the database file.
    #[cfg(test)]
    pub(crate) fn record(&self, event: impl FnOnce() -> DiskEvent) {
        if let Some(log) = &self.disk_log {
            log.push(event());
        }
    }

    /// Lowers every durable operation's physical growth allowance to `bytes` of redb
    /// allocation, after the guard headroom of the operation is charged.
    ///
    /// The cap exists for the test suites, which reach the
    /// allowance boundary without a 256 MiB transaction. It can only lower the
    /// allowance, never raise it, it leaves the `R(F) + G` gate untouched, and it does not
    /// enable the handle, so the production redb backend stays selected.
    #[must_use]
    pub fn with_growth_cap(mut self, bytes: u64) -> Self {
        self.growth_cap = Some(bytes);
        self
    }

    /// Returns the test cap on each operation's redb allocation, when one is set.
    #[must_use]
    pub const fn growth_cap(&self) -> Option<u64> {
        self.growth_cap
    }

    /// Replaces every capacity sample the admission sites take through this handle: available bytes become the computed reserve `R(F)` plus
    /// `headroom`, whatever the live filesystem reports.
    ///
    /// A reserve boundary is one byte wide, and a test that places it on the live free
    /// space loses to any other writer on the same filesystem. With the sample injected,
    /// `headroom` equal to the admitted quantity is exactly the boundary, deterministically.
    /// The override does not enable fault injection, so on a disabled handle the production
    /// redb backend stays selected. It exists for tests only; the daemon never constructs one, and a
    /// disabled handle leaves every admission site reading `fstatvfs` unchanged.
    #[must_use]
    pub fn with_capacity_headroom(mut self, headroom: u64) -> Self {
        self.capacity_headroom = Some(Arc::new(AtomicU64::new(headroom)));
        self
    }

    /// Moves the injected headroom, as space returning to or leaving the filesystem would.
    /// A handle created without an override refuses.
    pub fn set_capacity_headroom(&self, headroom: u64) -> Result<(), StorageError> {
        self.capacity_headroom
            .as_ref()
            .ok_or(StorageError::InvalidEncoding)?
            .store(headroom, Ordering::Release);
        Ok(())
    }

    /// Lets a checkpoint start after `manifests` manifests instead of the configured number, which
    /// is ten thousand at least. The override does not enable fault injection. It exists for tests
    /// only.
    #[must_use]
    pub fn with_checkpoint_after(mut self, manifests: u64) -> Self {
        self.checkpoint_manifests = Some(manifests);
        self
    }

    /// Returns the number of manifests that a test has set for the start of a checkpoint.
    pub(crate) const fn checkpoint_manifests(&self) -> Option<u64> {
        self.checkpoint_manifests
    }

    /// Lets the scan of a checkpoint read nothing until [`Self::release_checkpoint_scan`]. The
    /// storage owner serves everything else meanwhile. It exists for tests only.
    #[must_use]
    pub fn with_held_checkpoint_scan(mut self) -> Self {
        self.checkpoint_scan_held = Some(Arc::new(AtomicBool::new(true)));
        self
    }

    /// Lets the scan of a checkpoint go on.
    pub fn release_checkpoint_scan(&self) {
        if let Some(held) = &self.checkpoint_scan_held {
            held.store(false, Ordering::Release);
        }
    }

    /// Lets the next scan of a checkpoint read nothing, like [`Self::with_held_checkpoint_scan`].
    pub fn hold_checkpoint_scan(&self) {
        if let Some(held) = &self.checkpoint_scan_held {
            held.store(true, Ordering::Release);
        }
    }

    /// Reports whether a test holds the scan of a checkpoint.
    pub(crate) fn holds_checkpoint_scan(&self) -> bool {
        let held = self.checkpoint_scan_held.as_ref();
        held.is_some_and(|held| held.load(Ordering::Acquire))
    }

    /// Returns the capacity an admission site must use: the live sample, or, under a
    /// test-installed override, the sample's reserve plus the injected headroom.
    pub(crate) fn observed_capacity(
        &self,
        sampled: FilesystemCapacity,
    ) -> Result<FilesystemCapacity, StorageError> {
        let Some(headroom) = &self.capacity_headroom else {
            return Ok(sampled);
        };
        Ok(FilesystemCapacity {
            available_bytes: sampled
                .reserve_bytes
                .checked_add(headroom.load(Ordering::Acquire))
                .ok_or(StorageError::Overflow)?,
            reserve_bytes: sampled.reserve_bytes,
        })
    }

    /// Returns whether this handle can inject a fault.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        #[cfg(test)]
        if self.disk_log.is_some() {
            return true;
        }
        self.schedule.is_some()
    }

    /// Fails at the configured side of the selected logical boundary.
    pub fn check(
        &self,
        site: StorageFaultSite,
        boundary: StorageFaultBoundary,
    ) -> Result<(), StorageError> {
        #[cfg(test)]
        if let (Some(log), StorageFaultBoundary::After) = (&self.disk_log, boundary) {
            log.passed(site);
        }
        let Some(schedule) = &self.schedule else {
            return Ok(());
        };
        schedule
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .check(site, boundary)
    }

    /// Runs one real boundary with before/after injection.
    pub fn run<T>(
        &self,
        site: StorageFaultSite,
        operation: impl FnOnce() -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        self.check(site, StorageFaultBoundary::Before)?;
        let result = operation()?;
        self.check(site, StorageFaultBoundary::After)?;
        Ok(result)
    }

    /// Arms this fault controller relative to observations already made.
    ///
    /// Tests create the controller with an unreachable initial occurrence, open and fully
    /// reconstruct storage, then arm the next matching boundary. This prevents startup I/O from
    /// consuming a fault intended for the following mutation or maintenance operation.
    pub fn arm_after_current(&self, relative_occurrence: u64) -> Result<(), StorageError> {
        if relative_occurrence == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        let schedule = self
            .schedule
            .as_ref()
            .ok_or(StorageError::InvalidEncoding)?;
        let mut schedule = schedule.lock().map_err(|_| StorageError::Unavailable)?;
        if schedule.fired {
            return Err(StorageError::StaleState);
        }
        schedule.occurrence = schedule
            .observed
            .checked_add(relative_occurrence)
            .ok_or(StorageError::Overflow)?;
        Ok(())
    }

    /// Proves that the configured point fired; disabled handles succeed trivially.
    pub fn verify_fired(&self) -> Result<(), StorageError> {
        let Some(schedule) = &self.schedule else {
            return Ok(());
        };
        if schedule
            .lock()
            .map_err(|_| StorageError::Unavailable)?
            .fired
        {
            Ok(())
        } else {
            Err(StorageError::StaleState)
        }
    }
}
