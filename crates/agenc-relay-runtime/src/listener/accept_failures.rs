//! What a listener tells when the operating system gives it no connection.

use std::io;
use std::time::Duration;

use tokio::time::Instant;

use super::ConnectionObserver;
use crate::purpose::ListenerPurpose;
use crate::sync::Arc;

/// The shortest time between two reports of one listener.
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// Counts each failure at once and reports them together, so that a listener that fails twenty
/// times a second does not fill the log.
pub(super) struct AcceptFailures {
    purpose: ListenerPurpose,
    observer: Arc<dyn ConnectionObserver>,
    next_report: Instant,
    unreported: u64,
    last: Option<io::Error>,
}

impl AcceptFailures {
    pub(super) fn new(purpose: ListenerPurpose, observer: Arc<dyn ConnectionObserver>) -> Self {
        Self {
            purpose,
            observer,
            next_report: Instant::now(),
            unreported: 0,
            last: None,
        }
    }

    pub(super) fn record(&mut self, error: io::Error) {
        self.observer.accept_failed();
        self.unreported = self.unreported.saturating_add(1);
        self.last = Some(error);
        if Instant::now() >= self.next_report {
            self.report();
        }
    }

    /// Ends when failures have waited long enough for their report.
    pub(super) async fn are_due(&self) {
        if self.unreported == 0 {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep_until(self.next_report).await;
    }

    pub(super) fn report(&mut self) {
        let Some(last) = self.last.take() else {
            return;
        };
        let failures = std::mem::take(&mut self.unreported);
        self.observer
            .report_accept_failures(self.purpose, failures, &last);
        self.next_report = Instant::now() + REPORT_INTERVAL;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::{Mutex, lock};
    use rustix::io::Errno;

    #[derive(Default)]
    struct Told {
        failures: Mutex<u64>,
        reports: Mutex<Vec<(u64, Option<i32>)>>,
    }

    impl Told {
        fn failures(&self) -> u64 {
            *lock(&self.failures)
        }

        fn reports(&self) -> Vec<(u64, Option<i32>)> {
            std::mem::take(&mut *lock(&self.reports))
        }
    }

    impl ConnectionObserver for Told {
        fn accept_failed(&self) {
            *lock(&self.failures) += 1;
        }

        fn report_accept_failures(&self, _: ListenerPurpose, failures: u64, last: &io::Error) {
            lock(&self.reports).push((failures, last.raw_os_error()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_listener_counts_each_failure_and_reports_once_a_minute() {
        let told = Arc::new(Told::default());
        let mut failures = AcceptFailures::new(ListenerPurpose::ClientTls, told.clone());
        let started = Instant::now();
        failures.record(Errno::MFILE.into());
        assert_eq!(told.reports(), [(1, Some(Errno::MFILE.raw_os_error()))]);

        for error in [Errno::MFILE, Errno::MFILE, Errno::NOBUFS] {
            failures.record(error.into());
        }
        assert_eq!(told.failures(), 4);
        assert_eq!(told.reports(), [], "the first report is not a minute old");
        failures.are_due().await;
        assert_eq!(started.elapsed(), REPORT_INTERVAL);
        failures.report();
        assert_eq!(told.reports(), [(3, Some(Errno::NOBUFS.raw_os_error()))]);

        let quiet = tokio::time::timeout(10 * REPORT_INTERVAL, failures.are_due());
        assert!(quiet.await.is_err(), "nothing has failed since");
        failures.record(Errno::MFILE.into());
        assert_eq!(told.reports(), [(1, Some(Errno::MFILE.raw_os_error()))]);
    }
}
