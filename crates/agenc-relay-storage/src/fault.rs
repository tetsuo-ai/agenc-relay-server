//! Failures at chosen points of the work, for tests. A relay in use has none of them.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(test)]
use crate::disk_log::{DiskEvent, DiskLog};
use crate::{FilesystemCapacity, StorageError, StorageError::DatabaseRejected};

/// A point of the work at which a test can let something fail.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum StorageFaultSite {
    /// Reading a row of the database or of a backup.
    RecordRead,
    /// Writing, replacing or deleting a row.
    RecordWrite,
    /// Making the database file or a scratch file longer.
    Allocation,
    /// The beginning of a transaction that writes.
    TransactionBegin,
    /// The flush that publishes a transaction.
    TransactionFlush,
    /// Every flush of the database file, also outside of a transaction.
    DatabaseSync,
    /// Creating the temporary file of a guard.
    GuardTemporaryCreate,
    /// Writing the temporary file of a guard.
    GuardWrite,
    /// The flush of the temporary file of a guard.
    GuardFileSync,
    /// The rename that puts a guard at its place.
    GuardRename,
    /// The flush of the directory behind the rename of a guard.
    GuardDirectorySync,
    /// Drawing reserved nonces.
    NonceDraw,
    /// The rows of a batch, from sealing them to the end of their commit.
    Batch,
    /// One slice of the rows that a checkpoint reads.
    CheckpointScan,
    /// The transaction that stores a checkpoint.
    CheckpointInstall,
    /// Deleting what a checkpoint replaces.
    CheckpointPrune,
    /// Transaction that copies rows into the target of a restore.
    ConstructionBatch,
    /// Transaction that ends a restore: the marker is replaced by the finished operation.
    ConstructionCompletion,
    /// Reading a row for a backup.
    BackupRecord,
    /// The flush of a backup.
    BackupFileSync,
    /// The rename that puts a backup at its place.
    BackupRename,
    /// The flush of the directory behind the rename of a backup.
    BackupDirectorySync,
    /// Storing that a new key of the login index is on its way.
    LoginIndexRotationStart,
    /// Storing that a new key of the login index is complete.
    LoginIndexRotationFinish,
    /// Taking the lock of the writer.
    WriterLock,
    /// Asking how much of the disk is free.
    CapacityAdmission,
    /// Rename that installs the directory of a finished restore.
    ConstructionDirectoryRename,
}

impl StorageFaultSite {
    /// All points.
    pub const ALL: [Self; 27] = [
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
    ];
}

/// Whether the work at a point fails before it is done or after it.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum StorageFaultBoundary {
    /// Nothing is done.
    Before,
    /// It is done, but whoever asked for it is told that it failed.
    After,
}

/// What fails.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct StorageFaultCase {
    /// The point of the work.
    pub site: StorageFaultSite,
    /// Before or after it.
    pub boundary: StorageFaultBoundary,
}

impl StorageFaultCase {
    /// Returns every point with both of its sides.
    #[must_use]
    pub fn all() -> Vec<Self> {
        let sides = [StorageFaultBoundary::Before, StorageFaultBoundary::After];
        StorageFaultSite::ALL
            .into_iter()
            .flat_map(|site| sides.map(|boundary| Self { site, boundary }))
            .collect()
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
    let campaigns = StorageFaultCase::all().into_iter().map(|case| Campaign {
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

/// What a test changes about the storage. Its copies belong together, because the parts of the
/// storage each have one: a failure comes once in all of them.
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
    /// Changes nothing, as in a relay in use.
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Fails when the work comes to this point for the time `occurrence`. The first time is 1.
    pub fn new(case: StorageFaultCase, occurrence: u64) -> Result<Self, StorageError> {
        if occurrence == 0 {
            return Err(StorageError::InvalidEncoding);
        }
        let schedule = StorageFaultSchedule {
            case,
            occurrence,
            observed: 0,
            fired: false,
        };
        Ok(Self {
            schedule: Some(Arc::new(Mutex::new(schedule))),
            ..Self::default()
        })
    }

    /// Notes in `log` what is done to the files of the database, and fails nowhere.
    #[cfg(test)]
    pub(crate) fn recording(log: DiskLog) -> Self {
        Self {
            disk_log: Some(log),
            ..Self::default()
        }
    }

    /// Notes a change of the database file.
    #[cfg(test)]
    pub(crate) fn record(&self, event: impl FnOnce() -> DiskEvent) {
        if let Some(log) = &self.disk_log {
            log.push(event());
        }
    }

    /// Lets one operation add no more than this many bytes to the database, instead of 256 MiB.
    #[must_use]
    pub fn with_growth_cap(mut self, bytes: u64) -> Self {
        self.growth_cap = Some(bytes);
        self
    }

    /// Returns how much a test lets one operation add to the database.
    pub(crate) const fn growth_cap(&self) -> Option<u64> {
        self.growth_cap
    }

    /// Lets the disk have this much room above the reserve, whatever it really has.
    #[must_use]
    pub fn with_capacity_headroom(mut self, headroom: u64) -> Self {
        self.capacity_headroom = Some(Arc::new(AtomicU64::new(headroom)));
        self
    }

    /// Changes the room of [`Self::with_capacity_headroom`].
    pub fn set_capacity_headroom(&self, headroom: u64) -> Result<(), StorageError> {
        self.capacity_headroom
            .as_ref()
            .ok_or(StorageError::InvalidEncoding)?
            .store(headroom, Ordering::Release);
        Ok(())
    }

    /// Lets a checkpoint start after `manifests` manifests instead of the configured number, which
    /// is ten thousand at least.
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
    /// storage owner serves everything else meanwhile.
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

    /// Returns what the disk has, or the room that a test has set.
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

    /// Reports whether the database needs the file that asks this injector about everything.
    pub(crate) const fn watches_the_file(&self) -> bool {
        #[cfg(test)]
        if self.disk_log.is_some() {
            return true;
        }
        self.schedule.is_some()
    }

    /// Fails if this point is the one that a test has chosen.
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

    /// Does the work of one point, or fails before or after it.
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

    /// Fails when the work comes to the point for the time `relative_occurrence` from now on. So a
    /// test can open the database first, with an occurrence that never comes.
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

    /// How often the point of the fault has been reached.
    #[cfg(test)]
    pub(crate) fn reached(&self) -> Result<u64, StorageError> {
        let schedule = self.schedule.as_ref().ok_or(StorageError::StaleState)?;
        let schedule = schedule.lock().map_err(|_| StorageError::Unavailable)?;
        Ok(schedule.observed)
    }

    /// Fails if the failure has not come yet, so that a test shows what it says.
    pub fn verify_fired(&self) -> Result<(), StorageError> {
        let Some(schedule) = &self.schedule else {
            return Ok(());
        };
        let schedule = schedule.lock().map_err(|_| StorageError::Unavailable)?;
        schedule.fired.then_some(()).ok_or(StorageError::StaleState)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_comes_once_and_before_or_after_the_work_of_its_point() -> Result<(), StorageError>
    {
        for case in StorageFaultCase::all() {
            let faults = StorageFaultInjector::new(case, 2)?;
            let mut done = Vec::new();
            for time in 1..=3 {
                let result = faults.clone().run(case.site, || {
                    done.push(time);
                    Ok(())
                });
                assert_eq!(result.is_err(), time == 2, "{case:?}");
                assert_eq!(faults.verify_fired().is_ok(), time >= 2, "{case:?}");
            }
            let expected = match case.boundary {
                StorageFaultBoundary::Before => vec![1, 3],
                StorageFaultBoundary::After => vec![1, 2, 3],
            };
            assert_eq!(done, expected, "{case:?}");
        }
        Ok(())
    }

    #[test]
    fn a_test_can_choose_the_next_time() -> Result<(), StorageError> {
        let case = StorageFaultCase {
            site: StorageFaultSite::Batch,
            boundary: StorageFaultBoundary::After,
        };
        let faults = StorageFaultInjector::new(case, u64::MAX)?;
        faults.check(case.site, case.boundary)?;
        faults.arm_after_current(1)?;
        faults.check(StorageFaultSite::NonceDraw, case.boundary)?;
        faults.check(case.site, StorageFaultBoundary::Before)?;
        assert!(faults.check(case.site, case.boundary).is_err());
        faults.check(case.site, case.boundary)
    }
}
