//! What the log says when the storage takes no changes, or cannot read what it holds.

use agenc_relay_storage::StorageError;
use agenc_relay_types::MonotonicTick;

use crate::observe::adapter::RuntimeObserver;

/// The shortest time between two lines about refused changes, or about failed reads.
const REPORT_INTERVAL_MILLIS: u64 = 60_000;

/// Counts what happens often, and says when it is time for a line about it: the first time at
/// once, and then at most once a minute.
#[derive(Default)]
struct Repeated {
    unreported: u64,
    next_report: Option<MonotonicTick>,
}

impl Repeated {
    /// Counts one more. Returns how many the line stands for, if it is time for one.
    fn count(&mut self, now: MonotonicTick) -> Option<u64> {
        self.unreported = self.unreported.saturating_add(1);
        if self.next_report.is_some_and(|next| now < next) {
            return None;
        }
        self.next_report = now.checked_add(REPORT_INTERVAL_MILLIS).ok();
        Some(std::mem::take(&mut self.unreported))
    }
}

/// Reports refused changes together, because without room on the disk every change is refused.
/// Failed reads are reported in the same way.
#[derive(Default)]
pub(super) struct StorageRefusals {
    changes: Repeated,
    reads: Repeated,
    /// The log says that nothing is stored.
    is_reported: bool,
}

impl StorageRefusals {
    pub(super) fn record(
        &mut self,
        error: StorageError,
        now: MonotonicTick,
        observer: &RuntimeObserver,
    ) {
        if let Some(changes) = self.changes.count(now) {
            observer.storage_refused(error, changes);
            self.is_reported = true;
        }
    }

    pub(super) fn read_failed(
        &mut self,
        error: StorageError,
        now: MonotonicTick,
        observer: &RuntimeObserver,
    ) {
        if let Some(reads) = self.reads.count(now) {
            observer.storage_read_failed(error, reads);
        }
    }

    /// The storage has stored something.
    pub(super) fn end(&mut self, observer: &RuntimeObserver) {
        if std::mem::take(&mut self.is_reported) {
            observer.storage_resumed();
        }
    }
}
