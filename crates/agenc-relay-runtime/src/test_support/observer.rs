//! An observer whose figures and log a test can read.
#![forbid(unsafe_code)]

use std::io;

use agenc_relay_admin::StatsSelector;
use agenc_relay_types::{MonotonicClock as _, ServerId};

use super::TestResult;
use crate::clock::SystemMonotonicClock;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::events::{CorrelationSource, Severity};
use crate::observe::log::{LogFilter, LogRetention, LogTarget, LogWriter};
use crate::observe::metrics::Metrics;
use crate::sync::Arc;

/// A log that stays in memory.
struct LogLines(Vec<String>);

impl LogTarget for LogLines {
    fn open_segment(&mut self, _hour: u64) -> io::Result<()> {
        Ok(())
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        self.0.push(line.to_owned());
        Ok(())
    }

    fn retire_before(&mut self, _hour: u64, _limit: usize) -> io::Result<bool> {
        Ok(true)
    }
}

/// What an observer has counted and logged.
pub(crate) struct Observed {
    clock: SystemMonotonicClock,
    metrics: Arc<Metrics>,
    log: LogWriter<LogLines>,
}

/// A new observer.
pub(crate) fn observer() -> (Arc<RuntimeObserver>, Observed) {
    let server_id = ServerId::from_bytes([9; 16]);
    let correlation = Arc::new(CorrelationSource::new(10));
    let metrics = Arc::new(Metrics::new());
    let (log, handle) = LogWriter::start(
        LogLines(Vec::new()),
        LogRetention::DEFAULT,
        LogFilter::new(Severity::Debug),
        server_id,
        Arc::clone(&correlation),
    );
    let clock = SystemMonotonicClock::start();
    let observer = Arc::new(RuntimeObserver::new(
        server_id,
        clock,
        correlation,
        handle,
        Arc::clone(&metrics),
    ));
    let observed = Observed {
        clock,
        metrics,
        log,
    };
    (observer, observed)
}

impl Observed {
    /// What `STATS RATES` shows under this name.
    pub(crate) fn rate(&self, name: &str) -> TestResult<u64> {
        let shown = self.metrics.snapshot(self.clock.now().get() / 1_000);
        let mut rates = StatsSelector::Rates.fields().iter().zip(shown.rates);
        let rate = rates.find(|(shown, _)| **shown == name);
        Ok(rate.ok_or("no such figure")?.1)
    }

    /// What the lines about `event` have in `field`. This waits like `log`.
    pub(crate) async fn logged(self, event: &str, field: &str) -> Vec<String> {
        let (event, field) = (format!("event={event} "), format!("{field}="));
        let mut values = Vec::new();
        for line in self.log().await {
            let mut fields = line.split(' ').filter(|_| line.starts_with(&event));
            values.extend(fields.find_map(|word| word.strip_prefix(&field).map(str::to_owned)));
        }
        values
    }

    /// The lines of the log. This waits until nobody has the observer any more.
    pub(crate) async fn log(self) -> Vec<String> {
        let (LogLines(lines), _failures) = self.log.run().await;
        lines
    }
}
