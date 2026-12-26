//! What a test learns about everything that the storage does to the disk.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::StorageFaultSite;

/// The disk writes this many bytes at once or none of them.
const SECTOR: usize = 512;

/// One thing that is done to the files of a database.
#[derive(Clone, Debug)]
pub(crate) enum DiskEvent {
    /// These bytes are written to this place of the database.
    Write(u64, Vec<u8>),
    /// The database gets this length.
    SetLength(u64),
    /// The database is flushed.
    Flush,
    /// The file of a new guard is flushed.
    FlushGuard,
    /// This guard takes the place of the last one.
    ReplaceGuard(Vec<u8>),
    /// The directory is flushed, and with it the replacement of the guard.
    FlushDirectory,
    /// The system forgets what it has of the database in memory. The next reads come from the disk.
    ForgetCache,
    /// A nonce is drawn.
    DrawNonce,
    /// Whoever wanted something of the storage has the answer.
    Answer,
}

impl DiskEvent {
    /// Changes the database: everything at once, or each sector of a write for which `is_made` says
    /// so.
    pub(crate) fn apply(&self, database: &mut Vec<u8>, mut is_made: impl FnMut() -> bool) {
        match self {
            Self::SetLength(length) if is_made() => {
                database.resize(usize::try_from(*length).unwrap(), 0);
            }
            Self::Write(place, bytes) => {
                let mut place = usize::try_from(*place).unwrap();
                let mut rest = bytes.as_slice();
                while !rest.is_empty() {
                    let (sector, others) = rest.split_at(rest.len().min(SECTOR - place % SECTOR));
                    // Without its new length the file has no place for what is behind its end.
                    if is_made()
                        && let Some(target) = database.get_mut(place..place + sector.len())
                    {
                        target.copy_from_slice(sector);
                    }
                    place += sector.len();
                    rest = others;
                }
            }
            _ => {}
        }
    }
}

/// The events of one directory in their order.
#[derive(Clone, Debug)]
pub(crate) struct DiskLog {
    database: PathBuf,
    guard: PathBuf,
    events: Arc<Mutex<Vec<DiskEvent>>>,
    /// The database as the disk has it, if the system shows another one.
    on_disk: Arc<Mutex<Option<Vec<u8>>>>,
}

impl DiskLog {
    pub(crate) fn new(directory: &Path) -> Self {
        Self {
            database: directory.join("database.redb"),
            guard: directory.join("rollback.guard"),
            events: Arc::default(),
            on_disk: Arc::default(),
        }
    }

    /// Lets the disk have this database, whatever the file shows until its cache is forgotten.
    pub(crate) fn with_database_on_disk(self, database: Vec<u8>) -> Self {
        *self.on_disk.lock().unwrap() = Some(database);
        self
    }

    pub(crate) fn push(&self, event: DiskEvent) {
        let mut on_disk = self.on_disk.lock().unwrap();
        if let Some(database) = on_disk.as_mut() {
            event.apply(database, || true);
        }
        if let DiskEvent::ForgetCache = event
            && let Some(database) = on_disk.take()
        {
            std::fs::write(&self.database, database).unwrap();
        }
        self.events.lock().unwrap().push(event);
    }

    /// Notes what a boundary means for the disk, if it was passed. The file of the database notes its
    /// changes itself.
    pub(crate) fn passed(&self, site: StorageFaultSite) {
        match site {
            StorageFaultSite::GuardFileSync => self.push(DiskEvent::FlushGuard),
            StorageFaultSite::GuardRename => {
                self.push(DiskEvent::ReplaceGuard(std::fs::read(&self.guard).unwrap()));
            }
            StorageFaultSite::GuardDirectorySync => self.push(DiskEvent::FlushDirectory),
            StorageFaultSite::NonceDraw => self.push(DiskEvent::DrawNonce),
            _ => {}
        }
    }

    pub(crate) fn take(&self) -> Vec<DiskEvent> {
        std::mem::take(&mut self.events.lock().unwrap())
    }
}
