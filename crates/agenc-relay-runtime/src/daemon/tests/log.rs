//! The log of a relay, and what is in it.
#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use super::*;
use crate::clock::SystemMonotonicClock;
use crate::observe::adapter::RuntimeObserver;
use crate::observe::events::{CorrelationSource, Severity};
use crate::observe::log::{
    FileLogOwner, LogFilter, LogRetention, log_directory, prepare_log_directory,
};
use crate::observe::metrics::Metrics;
use crate::sync::Arc;

pub(super) struct Log {
    pub(super) owner: FileLogOwner,
    pub(super) observer: Arc<RuntimeObserver>,
    directory: PathBuf,
}

impl Log {
    pub(super) fn start(config: &Config) -> TestResult<Self> {
        let (server_id, data_dir) = (config.server.server_id, &config.server.data_dir);
        let correlation = Arc::new(CorrelationSource::new(1));
        let directory = log_directory(data_dir);
        prepare_log_directory(&directory)?;
        let (owner, log) = FileLogOwner::start(
            directory.clone(),
            LogRetention::DEFAULT,
            LogFilter::new(Severity::Info),
            server_id,
            Arc::clone(&correlation),
        )?;
        let observer = Arc::new(RuntimeObserver::new(
            server_id,
            SystemMonotonicClock::start(),
            correlation,
            log,
            Arc::new(Metrics::new()),
        ));
        Ok(Self {
            owner,
            observer,
            directory,
        })
    }

    /// The names of the events so far.
    pub(super) async fn events(&self) -> TestResult<Vec<String>> {
        self.owner.control().flush().await?;
        event_names(&lines_in(&self.directory)?)
    }
}

/// The log of a relay that has stopped.
pub(super) fn logged_lines(config: &Config) -> TestResult<Vec<String>> {
    lines_in(&log_directory(&config.server.data_dir))
}

/// The names of the events in the log of a relay that has stopped.
pub(super) fn logged_events(config: &Config) -> TestResult<Vec<String>> {
    event_names(&logged_lines(config)?)
}

fn lines_in(directory: &std::path::Path) -> TestResult<Vec<String>> {
    let files = fs::read_dir(directory)?.map(|file| Ok(file?.path()));
    let mut files: Vec<_> = files.collect::<std::io::Result<_>>()?;
    // There is a file for every hour.
    files.sort();
    let mut lines = Vec::new();
    for file in files {
        lines.extend(fs::read_to_string(file)?.lines().map(str::to_owned));
    }
    Ok(lines)
}

/// The names of the events in these lines of a log.
pub(super) fn event_names(lines: &[String]) -> TestResult<Vec<String>> {
    let name = |line: &String| {
        let (event, _) = line.strip_prefix("event=")?.split_once(' ')?;
        Some(event.to_owned())
    };
    let names: Option<_> = lines.iter().map(name).collect();
    Ok(names.ok_or("a line without an event")?)
}
