//! The bounded log writer.
//!
//! Emitters never block: an event that finds the queue full or cannot be
//! written is counted, and the count is reported later as its own closed
//! event. The writer opens one segment per coarse UTC hour with an atomic
//! create, retires segments older than the retention window in bounded
//! sweeps, and never enables debug output for a public listener.

use std::fs::{DirBuilder, File, OpenOptions, ReadDir};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};

use agenc_relay_config::{FileFault, check_own_directory, check_private_directory};
use agenc_relay_types::{ServerId, UtcSecond};
use tokio::sync::mpsc;

use crate::RuntimeError;
use crate::observe::events::{
    CorrelationSource, CountBucket, LogEvent, LogEventCode, LogSubject, Severity,
};
use crate::purpose::ListenerPurpose;
use crate::sync::Arc;

/// Events queued ahead of the writer task.
pub const LOG_QUEUE_CAPACITY: usize = 1_024;
/// How many lines of one minute may say the same. Strangers can cause lines as fast as they can
/// connect, and must not fill the disk with them.
pub const MAX_SAME_LINES_PER_MINUTE: u32 = 1_000;
/// Default retention, 24 hours.
pub const DEFAULT_LOG_RETENTION_HOURS: u64 = 24;
/// Hard maximum retention, 30 days.
pub const MAX_LOG_RETENTION_HOURS: u64 = 720;
/// Seconds in one coarse UTC hour, the segment unit.
pub const SECONDS_PER_HOUR: u64 = 3_600;
/// Segments deleted by one retention sweep.
pub const MAX_SEGMENT_DELETIONS_PER_SWEEP: usize = 64;
/// Directory entries examined by one retention sweep. Unrelated entries
/// cannot turn rotation into an unbounded blocking operation.
pub const MAX_DIRECTORY_ENTRIES_PER_SWEEP: usize = 4_096;
/// Segment file prefix under the log directory.
pub const SEGMENT_PREFIX: &str = "arcd-";
/// Segment file suffix.
pub const SEGMENT_SUFFIX: &str = ".log";
/// The mode with which the log directory is created.
const LOG_DIRECTORY_MODE: u32 = 0o700;
/// Exact private mode of each log segment.
pub const LOG_SEGMENT_MODE: u32 = 0o600;
/// The operating-system name of the joined blocking log owner.
pub const LOG_OWNER_THREAD_NAME: &str = "arcd-log";
/// The operating-system name of the helper that joins the blocking log owner.
pub const LOG_SHUTDOWN_THREAD_NAME: &str = "arcd-log-shutdown";

/// Retention in whole hours, 1..=720.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogRetention(u64);

impl LogRetention {
    /// The 24-hour default.
    pub const DEFAULT: Self = Self(DEFAULT_LOG_RETENTION_HOURS);

    /// Validates a retention window in hours.
    pub const fn hours(hours: u64) -> Result<Self, RuntimeError> {
        if hours == 0 || hours > MAX_LOG_RETENTION_HOURS {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(Self(hours))
    }

    /// Returns the window in hours.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Which events reach the queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LogFilter {
    minimum: Severity,
}

impl LogFilter {
    /// Admits `minimum` and above.
    #[must_use]
    pub const fn new(minimum: Severity) -> Self {
        Self { minimum }
    }

    /// Returns whether the event is written.
    ///
    /// Debug output is never admitted for a public listener purpose,
    /// whatever the configured minimum.
    #[must_use]
    pub fn admits(self, event: &LogEvent) -> bool {
        if event.severity() < self.minimum {
            return false;
        }
        !(event.severity() == Severity::Debug && event.purpose().is_some_and(is_public))
    }
}

const fn is_public(purpose: ListenerPurpose) -> bool {
    matches!(
        purpose,
        ListenerPurpose::ClientTls
            | ListenerPurpose::ClientWss
            | ListenerPurpose::ClientOnion
            | ListenerPurpose::Federation
    )
}

/// The cloneable emitter handed to every owner.
#[derive(Clone)]
pub struct LogHandle {
    sender: mpsc::Sender<LogQueueItem>,
    dropped: Arc<AtomicU64>,
    retention: Arc<AtomicU64>,
    filter: LogFilter,
}

impl LogHandle {
    /// Queues an event without blocking; returns whether it was queued.
    ///
    /// A filtered event is not counted as dropped; a full queue is.
    pub fn try_emit(&self, event: LogEvent) -> bool {
        if !self.filter.admits(&event) {
            return false;
        }
        let queued = self.sender.try_send(LogQueueItem::Event(event));
        if matches!(queued, Err(mpsc::error::TrySendError::Full(_))) {
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
        queued.is_ok()
    }

    /// Publishes a validated retention window for the blocking owner.
    pub fn set_retention(&self, retention: LogRetention) {
        self.retention.store(retention.get(), Ordering::Release);
    }
}

enum LogQueueItem {
    Event(LogEvent),
    ContinueRetention,
    Flush(std::sync::mpsc::SyncSender<()>),
    Stop(std::sync::mpsc::SyncSender<()>),
}

/// Where segments are written.
pub trait LogTarget: Send {
    /// Opens the segment for `hour` atomically, creating it if absent.
    fn open_segment(&mut self, hour: u64) -> io::Result<()>;

    /// Appends one line to the open segment, or nothing if it fails.
    fn write_line(&mut self, line: &str) -> io::Result<()>;

    /// Examines and deletes one bounded slice of segments strictly older than
    /// `hour`, returning whether the complete directory pass finished.
    fn retire_before(&mut self, hour: u64, limit: usize) -> io::Result<bool>;
}

/// The writer task state.
pub struct LogWriter<T: LogTarget> {
    receiver: mpsc::Receiver<LogQueueItem>,
    maintenance: mpsc::WeakSender<LogQueueItem>,
    target: T,
    retention: Arc<AtomicU64>,
    applied_retention: u64,
    retention_pending: bool,
    retention_retry_ready: bool,
    retention_queued: bool,
    current_hour: Option<u64>,
    dropped: Arc<AtomicU64>,
    reported_dropped: u64,
    server_id: ServerId,
    correlation: Arc<CorrelationSource>,
    /// Events that are not in the log, as long as it does not say so.
    unwritten: u64,
    /// When the last event happened, and how often each line came in its minute.
    last_second: UtcSecond,
    lines: Vec<(LogSubject, u32)>,
    /// The minute in which the log last said that events are missing.
    reported_minute: Option<u64>,
}

impl<T: LogTarget> LogWriter<T> {
    /// Creates the writer and its emitter handle.
    #[must_use]
    pub fn start(
        target: T,
        retention: LogRetention,
        filter: LogFilter,
        server_id: ServerId,
        correlation: Arc<CorrelationSource>,
    ) -> (Self, LogHandle) {
        let (sender, receiver) = mpsc::channel(LOG_QUEUE_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let retention_hours = Arc::new(AtomicU64::new(retention.get()));
        let handle = LogHandle {
            sender,
            dropped: Arc::clone(&dropped),
            retention: Arc::clone(&retention_hours),
            filter,
        };
        let writer = Self {
            receiver,
            maintenance: handle.sender.downgrade(),
            target,
            retention: retention_hours,
            applied_retention: retention.get(),
            retention_pending: false,
            retention_retry_ready: false,
            retention_queued: false,
            current_hour: None,
            dropped,
            reported_dropped: 0,
            server_id,
            correlation,
            unwritten: 0,
            last_second: UtcSecond::from_unix_seconds(0),
            lines: Vec::new(),
            reported_minute: None,
        };
        (writer, handle)
    }

    /// Test-only async driver for in-memory targets. Production uses only
    /// the named blocking owner below.
    #[cfg(test)]
    pub(crate) async fn run(mut self) -> (T, u64) {
        while let Some(item) = self.receiver.recv().await {
            if self.handle_item(item) {
                break;
            }
        }
        (self.target, self.unwritten)
    }

    fn run_blocking(mut self) {
        while let Some(item) = self.receiver.blocking_recv() {
            if self.handle_item(item) {
                break;
            }
        }
    }

    fn handle_item(&mut self, item: LogQueueItem) -> bool {
        let stopped = match item {
            LogQueueItem::Event(event) => {
                self.write(&event);
                self.report_missing(event.utc_second());
                false
            }
            LogQueueItem::ContinueRetention => {
                self.retention_queued = false;
                self.continue_retention();
                false
            }
            LogQueueItem::Flush(reply) => {
                let _sent = reply.send(());
                false
            }
            LogQueueItem::Stop(reply) => {
                self.receiver.close();
                while let Ok(item) = self.receiver.try_recv() {
                    match item {
                        LogQueueItem::Event(event) => {
                            self.write(&event);
                            self.report_missing(event.utc_second());
                        }
                        LogQueueItem::ContinueRetention => {
                            self.retention_queued = false;
                            self.continue_retention();
                        }
                        LogQueueItem::Flush(waiter) | LogQueueItem::Stop(waiter) => {
                            let _sent = waiter.send(());
                        }
                    }
                }
                // No other line comes that could say it later.
                self.reported_minute = None;
                self.report_missing(self.last_second);
                let _sent = reply.send(());
                true
            }
        };
        if !stopped {
            self.schedule_retention();
        }
        stopped
    }

    /// Writes one event synchronously; segments roll at hour boundaries.
    pub fn write(&mut self, event: &LogEvent) {
        if self.comes_too_often(event) || self.try_write(event).is_err() {
            self.unwritten = self.unwritten.saturating_add(1);
        }
    }

    /// Counts the event, and says whether its minute has enough lines like it.
    fn comes_too_often(&mut self, event: &LogEvent) -> bool {
        let before = std::mem::replace(&mut self.last_second, event.utc_second());
        if minute_of(before) != minute_of(self.last_second) {
            self.lines.clear();
        }
        let subject = event.subject();
        match self.lines.iter_mut().find(|(line, _)| *line == subject) {
            Some((_, count)) => {
                *count = count.saturating_add(1);
                *count > MAX_SAME_LINES_PER_MINUTE
            }
            None => {
                self.lines.push((subject, 1));
                false
            }
        }
    }

    fn try_write(&mut self, event: &LogEvent) -> io::Result<()> {
        let hour = event.utc_second().get() / SECONDS_PER_HOUR;
        if self.current_hour != Some(hour) {
            self.roll(hour)?;
            self.advance_retention(hour);
        } else if !self.retention_queued
            && (self.retention_pending
                || self.retention.load(Ordering::Acquire) != self.applied_retention)
        {
            self.advance_retention(hour);
        }
        self.target.write_line(&event.to_string())
    }

    fn roll(&mut self, hour: u64) -> io::Result<()> {
        self.target.open_segment(hour)?;
        self.current_hour = Some(hour);
        Ok(())
    }

    fn sweep(&mut self, hour: u64, retention: u64) -> io::Result<bool> {
        let oldest_kept = hour.saturating_sub(retention.saturating_sub(1));
        self.target
            .retire_before(oldest_kept, MAX_SEGMENT_DELETIONS_PER_SWEEP)
    }

    fn advance_retention(&mut self, hour: u64) {
        let retention = self.retention.load(Ordering::Acquire);
        match self.sweep(hour, retention) {
            Ok(true) => {
                self.applied_retention = retention;
                self.retention_pending = false;
                self.retention_retry_ready = false;
            }
            Ok(false) => {
                self.retention_pending = true;
                self.retention_retry_ready = true;
            }
            Err(_) => {
                self.retention_pending = true;
                self.retention_retry_ready = false;
            }
        }
    }

    fn continue_retention(&mut self) {
        let Some(hour) = self.current_hour else {
            self.retention_pending = false;
            self.retention_retry_ready = false;
            return;
        };
        if !self.retention_pending
            && self.retention.load(Ordering::Acquire) == self.applied_retention
        {
            self.retention_retry_ready = false;
            return;
        }
        self.advance_retention(hour);
    }

    fn schedule_retention(&mut self) {
        if !self.retention_pending || !self.retention_retry_ready || self.retention_queued {
            return;
        }
        let Some(sender) = self.maintenance.upgrade() else {
            return;
        };
        if sender.try_send(LogQueueItem::ContinueRetention).is_ok() {
            self.retention_queued = true;
        }
    }

    /// Says how many events are missing, at most once a minute. If this cannot be written either,
    /// the next report does.
    fn report_missing(&mut self, utc_second: UtcSecond) {
        let minute = Some(minute_of(utc_second));
        let dropped = self.dropped.load(Ordering::Acquire);
        let missing = dropped
            .saturating_sub(self.reported_dropped)
            .saturating_add(self.unwritten);
        if missing == 0 || self.reported_minute == minute {
            return;
        }
        let event = LogEvent::new(
            LogEventCode::LogDropped,
            Severity::Warning,
            utc_second,
            self.server_id,
            self.correlation.next(),
        )
        .with_count(CountBucket::from_count(missing));
        if self.try_write(&event).is_ok() {
            self.reported_dropped = dropped;
            self.unwritten = 0;
            self.reported_minute = minute;
        }
    }
}

fn minute_of(utc_second: UtcSecond) -> u64 {
    utc_second.get() / 60
}

/// Segments as hourly files under one directory.
pub struct FileLogTarget {
    directory: PathBuf,
    open: Option<File>,
    retention_cursor: Option<RetentionCursor>,
}

struct RetentionCursor {
    oldest_kept: u64,
    entries: ReadDir,
}

impl FileLogTarget {
    /// Writes under `directory`, which must already exist with the
    /// operator's permissions.
    #[must_use]
    pub fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            open: None,
            retention_cursor: None,
        }
    }

    fn segment_path(&self, hour: u64) -> PathBuf {
        self.directory
            .join(format!("{SEGMENT_PREFIX}{hour}{SEGMENT_SUFFIX}"))
    }
}

/// Cloneable control path for the joined blocking log owner.
#[derive(Clone)]
pub struct FileLogControl {
    sender: mpsc::Sender<LogQueueItem>,
}

impl FileLogControl {
    fn send_blocking(&self, mut item: LogQueueItem) -> Result<(), RuntimeError> {
        loop {
            match self.sender.try_send(item) {
                Ok(()) => return Ok(()),
                Err(mpsc::error::TrySendError::Full(returned)) => {
                    item = returned;
                    thread::yield_now();
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Err(RuntimeError::Cancelled);
                }
            }
        }
    }

    fn flush_blocking(&self) -> Result<(), RuntimeError> {
        let (reply, response) = std::sync::mpsc::sync_channel(0);
        self.send_blocking(LogQueueItem::Flush(reply))?;
        response.recv().map_err(|_| RuntimeError::Cancelled)
    }

    fn stop_blocking(&self) -> Result<(), RuntimeError> {
        let (reply, response) = std::sync::mpsc::sync_channel(0);
        self.send_blocking(LogQueueItem::Stop(reply))?;
        response.recv().map_err(|_| RuntimeError::Cancelled)
    }

    /// Waits until every event queued before this call has reached the file
    /// owner. The wait itself runs on Tokio's blocking pool.
    pub async fn flush(&self) -> Result<(), RuntimeError> {
        let control = self.clone();
        tokio::task::spawn_blocking(move || control.flush_blocking())
            .await
            .map_err(|_| RuntimeError::Cancelled)??;
        Ok(())
    }
}

/// The named filesystem owner. The thread is joined explicitly during the
/// runtime stop phase; no filesystem operation runs on an async worker.
pub struct FileLogOwner {
    control: FileLogControl,
    thread: Option<JoinHandle<()>>,
    shutdown_sender: Option<std::sync::mpsc::SyncSender<FileLogShutdownWork>>,
    shutdown_thread: Option<JoinHandle<Result<(), RuntimeError>>>,
}

struct FileLogShutdownWork {
    control: FileLogControl,
    thread: JoinHandle<()>,
}

impl FileLogShutdownWork {
    fn run(self) -> Result<(), RuntimeError> {
        let stop_result = self.control.stop_blocking();
        let join_result = self.thread.join().map_err(|_| RuntimeError::Cancelled);
        stop_result?;
        join_result
    }
}

/// Pollable ownership of the log thread prepared for bounded shutdown.
///
/// The named helper is created before the log owner starts, so shutdown never
/// needs to create an operating-system thread while resources are low.
pub struct FileLogShutdown {
    work: Option<FileLogShutdownWork>,
    sender: Option<std::sync::mpsc::SyncSender<FileLogShutdownWork>>,
    thread: Option<JoinHandle<Result<(), RuntimeError>>>,
    result: Option<Result<(), RuntimeError>>,
}

impl FileLogShutdown {
    /// Starts the blocking owner close on its named helper thread.
    pub fn start(&mut self) -> Result<(), RuntimeError> {
        if self.work.is_none() {
            return self.result.unwrap_or(Ok(()));
        }
        let work = self.work.take().ok_or(RuntimeError::Cancelled)?;
        let Some(sender) = self.sender.take() else {
            self.work = Some(work);
            return Err(RuntimeError::Cancelled);
        };
        match sender.try_send(work) {
            Ok(()) => {
                drop(sender);
                Ok(())
            }
            Err(
                std::sync::mpsc::TrySendError::Full(work)
                | std::sync::mpsc::TrySendError::Disconnected(work),
            ) => {
                self.work = Some(work);
                Err(RuntimeError::Cancelled)
            }
        }
    }

    /// Polls once, joining only after the helper reports it has finished.
    pub fn try_complete(&mut self) -> Option<Result<(), RuntimeError>> {
        if let Some(result) = self.result {
            return Some(result);
        }
        let thread = self.thread.as_ref()?;
        if !thread.is_finished() {
            return None;
        }
        let result = self
            .thread
            .take()
            .and_then(|thread| thread.join().ok())
            .unwrap_or(Err(RuntimeError::Cancelled));
        self.result = Some(result);
        Some(result)
    }

    fn wait(mut self) -> Result<(), RuntimeError> {
        if let Err(start_error) = self.start() {
            let cleanup = self.work.take().ok_or(RuntimeError::Cancelled)?.run();
            drop(self.sender.take());
            let helper = self
                .thread
                .take()
                .map(|thread| thread.join().map_err(|_| RuntimeError::Cancelled))
                .transpose()?;
            cleanup?;
            if let Some(result) = helper {
                result?;
            }
            return Err(start_error);
        }
        if let Some(result) = self.result {
            return result;
        }
        self.thread
            .take()
            .ok_or(RuntimeError::Cancelled)?
            .join()
            .map_err(|_| RuntimeError::Cancelled)?
    }
}

impl FileLogOwner {
    /// Starts the bounded writer in a directory that [`prepare_log_directory`] has checked.
    pub fn start(
        directory: PathBuf,
        retention: LogRetention,
        filter: LogFilter,
        server_id: ServerId,
        correlation: Arc<CorrelationSource>,
    ) -> io::Result<(Self, LogHandle)> {
        let (writer, handle) = LogWriter::start(
            FileLogTarget::new(directory),
            retention,
            filter,
            server_id,
            correlation,
        );
        let control = FileLogControl {
            sender: handle.sender.clone(),
        };
        let (shutdown_sender, shutdown_receiver) = std::sync::mpsc::sync_channel(1);
        let shutdown_thread = thread::Builder::new()
            .name(LOG_SHUTDOWN_THREAD_NAME.to_owned())
            .spawn(move || match shutdown_receiver.recv() {
                Ok(work) => FileLogShutdownWork::run(work),
                Err(_) => Err(RuntimeError::Cancelled),
            })?;
        let thread = match thread::Builder::new()
            .name(LOG_OWNER_THREAD_NAME.to_owned())
            .spawn(move || writer.run_blocking())
        {
            Ok(thread) => thread,
            Err(error) => {
                drop(shutdown_sender);
                let _ = shutdown_thread.join();
                return Err(error);
            }
        };
        Ok((
            Self {
                control,
                thread: Some(thread),
                shutdown_sender: Some(shutdown_sender),
                shutdown_thread: Some(shutdown_thread),
            },
            handle,
        ))
    }

    /// Returns the flush authority retained by shutdown composition.
    #[must_use]
    pub fn control(&self) -> FileLogControl {
        self.control.clone()
    }

    /// Returns the fixed operating-system thread name while it is live.
    #[must_use]
    pub fn thread_name(&self) -> Option<&str> {
        self.thread
            .as_ref()
            .and_then(|thread| thread.thread().name())
    }

    /// Transfers the owner into a pollable shutdown value without blocking.
    #[must_use]
    pub fn into_shutdown(mut self) -> FileLogShutdown {
        let work = self.thread.take().map(|thread| FileLogShutdownWork {
            control: self.control.clone(),
            thread,
        });
        FileLogShutdown {
            result: (work.is_none() && self.shutdown_thread.is_none()).then_some(Ok(())),
            work,
            sender: self.shutdown_sender.take(),
            thread: self.shutdown_thread.take(),
        }
    }

    /// Stops and joins the named thread on Tokio's blocking pool.
    pub async fn shutdown(self) -> Result<(), RuntimeError> {
        tokio::task::spawn_blocking(move || self.into_shutdown().wait())
            .await
            .map_err(|_| RuntimeError::Cancelled)?
    }
}

impl Drop for FileLogOwner {
    fn drop(&mut self) {
        let work = self.thread.take().map(|thread| FileLogShutdownWork {
            control: self.control.clone(),
            thread,
        });
        if work.is_none() && self.shutdown_thread.is_none() {
            return;
        }
        let shutdown = FileLogShutdown {
            result: None,
            work,
            sender: self.shutdown_sender.take(),
            thread: self.shutdown_thread.take(),
        };
        let _result = shutdown.wait();
    }
}

/// The directory of the log of a relay with this data directory.
#[must_use]
pub fn log_directory(data_dir: &Path) -> PathBuf {
    data_dir.join("logs")
}

/// Checks that a start can use the log directory, or create it if it is missing. Returns which of
/// the two directories does not let it.
pub fn check_log_directory(directory: &Path) -> Result<(), (PathBuf, FileFault)> {
    let (checked, directory) = match (check_private_directory(directory), directory.parent()) {
        (Err(FileFault::Missing), Some(data_dir)) => (check_own_directory(data_dir), data_dir),
        (checked, _) => (checked, directory),
    };
    checked.map_err(|fault| (directory.to_path_buf(), fault))
}

/// Creates the log directory if it is missing, and checks it.
pub fn prepare_log_directory(directory: &Path) -> Result<(), FileFault> {
    match DirBuilder::new().mode(LOG_DIRECTORY_MODE).create(directory) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
            Err(FileFault::from_io(&error))
        }
        _ => check_private_directory(directory),
    }
}

/// Parses the hour of one segment file name.
#[must_use]
pub fn segment_hour(name: &str) -> Option<u64> {
    let digits = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    if digits.is_empty() || digits.len() > 20 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

impl LogTarget for FileLogTarget {
    fn open_segment(&mut self, hour: u64) -> io::Result<()> {
        // A restart inside the same hour appends; a fresh hour creates
        // atomically so a rotation is never observable half-done.
        let path = self.segment_path(hour);
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(LOG_SEGMENT_MODE)
            .open(&path)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        if !metadata.file_type().is_file()
            || metadata.permissions().mode() & 0o777 != LOG_SEGMENT_MODE
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "log segment is not a private regular file",
            ));
        }
        self.open = Some(file);
        Ok(())
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        let file = self
            .open
            .as_mut()
            .ok_or_else(|| io::Error::other("no open log segment"))?;
        let end = file.metadata()?.len();
        let written = file.write_all(format!("{line}\n").as_bytes());
        if written.is_err() {
            // A disk that gets full takes the beginning of the line.
            file.set_len(end)?;
        }
        written
    }

    fn retire_before(&mut self, hour: u64, limit: usize) -> io::Result<bool> {
        self.retire_before_bounded(hour, limit, MAX_DIRECTORY_ENTRIES_PER_SWEEP)
    }
}

impl FileLogTarget {
    fn retire_before_bounded(
        &mut self,
        hour: u64,
        deletion_limit: usize,
        entry_limit: usize,
    ) -> io::Result<bool> {
        if self
            .retention_cursor
            .as_ref()
            .is_none_or(|cursor| cursor.oldest_kept != hour)
        {
            self.retention_cursor = Some(RetentionCursor {
                oldest_kept: hour,
                entries: std::fs::read_dir(&self.directory)?,
            });
        }
        let result = match self.retention_cursor.as_mut() {
            Some(cursor) => scan_retention_cursor(cursor, deletion_limit, entry_limit),
            None => Ok(true),
        };
        if !matches!(&result, Ok(false)) {
            self.retention_cursor = None;
        }
        result
    }
}

fn scan_retention_cursor(
    cursor: &mut RetentionCursor,
    deletion_limit: usize,
    entry_limit: usize,
) -> io::Result<bool> {
    let mut deleted = 0_usize;
    let mut examined = 0_usize;
    while deleted < deletion_limit && examined < entry_limit {
        let Some(entry) = cursor.entries.next() else {
            return Ok(true);
        };
        let entry = entry?;
        examined = examined.saturating_add(1);
        let name = entry.file_name();
        let Some(segment) = name.to_str().and_then(segment_hour) else {
            continue;
        };
        if segment < cursor.oldest_kept && remove_segment(&entry.path())? {
            deleted = deleted.saturating_add(1);
        }
    }
    Ok(false)
}

fn remove_segment(path: &Path) -> io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::observe::events::{AccountRefusalReason, PublicErrorCode};

    struct MemoryTarget {
        segments: BTreeMap<u64, Vec<String>>,
        open: Option<u64>,
        fail_open: bool,
        fail_write: bool,
    }

    impl MemoryTarget {
        fn new() -> Self {
            Self {
                segments: BTreeMap::new(),
                open: None,
                fail_open: false,
                fail_write: false,
            }
        }
    }

    impl LogTarget for MemoryTarget {
        fn open_segment(&mut self, hour: u64) -> io::Result<()> {
            if self.fail_open {
                return Err(io::Error::other("open refused"));
            }
            self.segments.entry(hour).or_default();
            self.open = Some(hour);
            Ok(())
        }

        fn write_line(&mut self, line: &str) -> io::Result<()> {
            if self.fail_write {
                return Err(io::Error::other("write refused"));
            }
            let hour = self.open.ok_or_else(|| io::Error::other("closed"))?;
            self.segments.entry(hour).or_default().push(line.to_owned());
            Ok(())
        }

        fn retire_before(&mut self, hour: u64, limit: usize) -> io::Result<bool> {
            let victims: Vec<u64> = self
                .segments
                .keys()
                .copied()
                .filter(|segment| *segment < hour)
                .take(limit)
                .collect();
            for victim in &victims {
                self.segments.remove(victim);
            }
            Ok(!self.segments.keys().any(|segment| *segment < hour))
        }
    }

    fn server_id() -> ServerId {
        ServerId::from_bytes([3; 16])
    }

    fn event(code: LogEventCode, severity: Severity, second: u64) -> LogEvent {
        LogEvent::new(
            code,
            severity,
            UtcSecond::from_unix_seconds(second),
            server_id(),
            CorrelationSource::new(0).next(),
        )
    }

    fn writer(target: MemoryTarget, retention: u64) -> (LogWriter<MemoryTarget>, LogHandle) {
        LogWriter::start(
            target,
            LogRetention::hours(retention).unwrap_or(LogRetention::DEFAULT),
            LogFilter::new(Severity::Debug),
            server_id(),
            Arc::new(CorrelationSource::new(100)),
        )
    }

    #[test]
    fn retention_validates_and_the_filter_never_admits_public_debug() {
        assert_eq!(
            LogRetention::hours(0).err(),
            Some(RuntimeError::InvalidValue)
        );
        assert_eq!(
            LogRetention::hours(721).err(),
            Some(RuntimeError::InvalidValue)
        );
        assert_eq!(LogRetention::hours(720).map(LogRetention::get), Ok(720));
        assert_eq!(LogRetention::DEFAULT.get(), 24);
        let filter = LogFilter::new(Severity::Debug);
        let public_debug = event(LogEventCode::ConnectionClosed, Severity::Debug, 0)
            .with_purpose(ListenerPurpose::ClientTls);
        assert!(!filter.admits(&public_debug));
        let onion_debug = event(LogEventCode::ConnectionClosed, Severity::Debug, 0)
            .with_purpose(ListenerPurpose::ClientOnion);
        assert!(!filter.admits(&onion_debug));
        let admin_debug = event(LogEventCode::AdminAuthenticated, Severity::Debug, 0)
            .with_purpose(ListenerPurpose::AdminLocal);
        assert!(filter.admits(&admin_debug));
        let bare_debug = event(LogEventCode::ProcessStarted, Severity::Debug, 0);
        assert!(filter.admits(&bare_debug));
        let strict = LogFilter::new(Severity::Warning);
        assert!(!strict.admits(&event(LogEventCode::ProcessStarted, Severity::Info, 0)));
        assert!(strict.admits(&event(LogEventCode::Crash, Severity::Critical, 0)));
    }

    #[tokio::test]
    async fn the_writer_rolls_segments_by_hour_and_retires_beyond_retention() {
        let (writer, handle) = writer(MemoryTarget::new(), 2);
        assert!(handle.try_emit(event(LogEventCode::ProcessStarted, Severity::Info, 10)));
        assert!(handle.try_emit(event(LogEventCode::ListenerOpened, Severity::Info, 3_599)));
        assert!(handle.try_emit(event(LogEventCode::ListenerOpened, Severity::Info, 3_600)));
        assert!(handle.try_emit(event(LogEventCode::ListenerClosed, Severity::Info, 7_200)));
        assert!(handle.try_emit(event(LogEventCode::ShutdownStop, Severity::Info, 10_800)));
        drop(handle);
        let (target, unwritten) = writer.run().await;
        assert_eq!(unwritten, 0);
        assert_eq!(
            target.segments.keys().copied().collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert_eq!(target.segments.get(&2).map(Vec::len), Some(1));
        assert!(
            target
                .segments
                .get(&3)
                .and_then(|lines| lines.first())
                .is_some_and(
                    |line| line.starts_with("event=shutdown_stop severity=info utc=10800")
                )
        );
    }

    #[tokio::test]
    async fn dropped_events_are_counted_and_reported_once_as_a_closed_event() {
        let (mut writer, handle) = writer(MemoryTarget::new(), 24);
        for second in 0..LOG_QUEUE_CAPACITY as u64 {
            assert!(handle.try_emit(event(
                LogEventCode::ConnectionAdmitted,
                Severity::Info,
                second
            )));
        }
        assert!(!handle.try_emit(event(LogEventCode::ConnectionAdmitted, Severity::Info, 1)));
        assert!(!handle.try_emit(event(LogEventCode::ConnectionAdmitted, Severity::Info, 2)));
        assert_eq!(handle.dropped.load(Ordering::Acquire), 2);
        let filtered = event(LogEventCode::ConnectionAdmitted, Severity::Debug, 3)
            .with_purpose(ListenerPurpose::ClientTls);
        assert!(!handle.try_emit(filtered));
        let dropped = handle.dropped.load(Ordering::Acquire);
        assert_eq!(dropped, 2, "a filtered event is not a drop");
        let first = writer.receiver.recv().await;
        assert!(matches!(first, Some(LogQueueItem::Event(_))));
        writer.write(&event(LogEventCode::ConnectionAdmitted, Severity::Info, 0));
        writer.report_missing(UtcSecond::from_unix_seconds(5));
        writer.report_missing(UtcSecond::from_unix_seconds(6));
        let lines = writer.target.segments.get(&0).cloned().unwrap_or_default();
        assert_eq!(lines.len(), 2);
        let dropped = lines.get(1).cloned().unwrap_or_default();
        assert!(dropped.contains("event=log_dropped severity=warning"));
        assert!(dropped.contains("count=le_10"));
        assert!(dropped.contains("utc=5"));
    }

    #[test]
    fn a_closed_writer_is_not_counted_as_queue_saturation() {
        let (writer, handle) = writer(MemoryTarget::new(), 24);
        drop(writer);
        assert!(!handle.try_emit(event(LogEventCode::ConnectionAdmitted, Severity::Info, 1,)));
        assert_eq!(handle.dropped.load(Ordering::Acquire), 0);
    }

    #[test]
    fn the_log_says_how_many_lines_could_not_be_written() {
        let mut failing = MemoryTarget::new();
        failing.fail_open = true;
        let (mut writer, _handle) = writer(failing, 24);
        let happens = |writer: &mut LogWriter<MemoryTarget>, code| {
            writer.handle_item(LogQueueItem::Event(event(code, Severity::Info, 0)));
        };
        happens(&mut writer, LogEventCode::ProcessStarted);
        writer.target.fail_open = false;
        writer.target.fail_write = true;
        happens(&mut writer, LogEventCode::ListenerOpened);
        writer.target.fail_write = false;
        happens(&mut writer, LogEventCode::ShutdownQuiesce);
        happens(&mut writer, LogEventCode::ShutdownDrain);
        let lines = writer.target.segments.get(&0).cloned().unwrap_or_default();
        let described = lines.iter().map(|line| {
            let fields = line.split(' ');
            fields
                .filter(|field| field.starts_with("event=") || field.starts_with("count="))
                .collect::<Vec<_>>()
                .join(" ")
        });
        assert_eq!(
            described.collect::<Vec<_>>(),
            [
                "event=shutdown_quiesce",
                "event=log_dropped count=le_10",
                "event=shutdown_drain"
            ]
        );
    }

    /// Nothing else keeps a stranger from connecting as fast as he can.
    #[test]
    fn a_minute_takes_a_limited_number_of_lines_that_say_the_same() {
        let (mut writer, _handle) = writer(MemoryTarget::new(), 24);
        let warning = |code, second| {
            event(code, Severity::Warning, second)
                .with_purpose(ListenerPurpose::ClientTls)
                .with_error(PublicErrorCode::AdmissionRefused)
        };
        let refused = |second| warning(LogEventCode::ConnectionRefused, second);
        let flood = (0..MAX_SAME_LINES_PER_MINUTE + 50).map(|n| refused(60 + u64::from(n / 20)));
        let others = [
            warning(LogEventCode::ConnectionClosed, 119),
            refused(119).with_purpose(ListenerPurpose::Federation),
            refused(119).with_error(PublicErrorCode::LimitExceeded),
            refused(119).with_refusal(AccountRefusalReason::RateLimit),
            refused(120),
        ];
        for event in flood.chain(others) {
            writer.handle_item(LogQueueItem::Event(event));
        }
        let lines = writer.target.segments.get(&0).cloned().unwrap_or_default();
        let told = |line: &String| {
            let fields = line.split(' ').filter(|field| {
                let common = ["severity=", "server=", "version=", "correlation="];
                !common.iter().any(|name| field.starts_with(name))
            });
            fields.collect::<Vec<_>>().join(" ")
        };
        let (flooded, others) = lines.split_at(MAX_SAME_LINES_PER_MINUTE as usize);
        let is_refused = |line: &String| line.starts_with("event=connection_refused ");
        assert!(flooded.iter().all(is_refused));
        assert_eq!(
            others.iter().map(told).collect::<Vec<_>>(),
            [
                "event=log_dropped utc=110 count=le_1",
                "event=connection_closed utc=119 purpose=client_tls error=admission_refused",
                "event=connection_refused utc=119 purpose=federation error=admission_refused",
                "event=connection_refused utc=119 purpose=client_tls error=limit_exceeded",
                "event=connection_refused utc=119 purpose=client_tls error=admission_refused \
                 reason=rate_limit",
                "event=connection_refused utc=120 purpose=client_tls error=admission_refused",
                "event=log_dropped utc=120 count=le_100",
            ]
        );
    }

    #[test]
    fn the_end_of_the_log_says_how_many_lines_are_still_missing() {
        let (mut writer, _handle) = writer(MemoryTarget::new(), 24);
        for _ in 0..MAX_SAME_LINES_PER_MINUTE + 3 {
            let refused = event(LogEventCode::ConnectionRefused, Severity::Warning, 7);
            assert!(!writer.handle_item(LogQueueItem::Event(refused)));
        }
        let (reply, _answer) = std::sync::mpsc::sync_channel(1);
        assert!(writer.handle_item(LogQueueItem::Stop(reply)));
        let lines = writer.target.segments.get(&0).cloned().unwrap_or_default();
        let dropped = lines.iter().filter(|line| line.contains("log_dropped"));
        let counts = dropped.map(|line| line.contains(" utc=7 ") && line.contains(" count=le_10 "));
        assert_eq!(counts.collect::<Vec<_>>(), [false, true]);
    }

    #[test]
    fn the_guide_says_how_many_lines_may_say_the_same() {
        let guide = include_str!("../../../../docs/operator-guide.md").replace(',', "");
        let words = guide.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
        let limit =
            format!("what it has said {MAX_SAME_LINES_PER_MINUTE} times in the same minute");
        assert!(words.contains(&limit), "{limit}");
    }

    /// A file that has nearly its greatest size takes a part of a line, as a disk without room does.
    #[test]
    fn a_line_that_does_not_fit_leaves_nothing_behind() -> io::Result<()> {
        let directory = scratch_directory("torn")?;
        let mut target = FileLogTarget::new(directory.clone());
        target.open_segment(1)?;
        let file = File::options()
            .write(true)
            .open(directory.join("arcd-1.log"))?;
        let (mut fits, mut too_much) = (0, 1_u64 << 63);
        while too_much - fits > 1 {
            let middle = fits + (too_much - fits) / 2;
            if file.set_len(middle).is_ok() {
                fits = middle;
            } else {
                too_much = middle;
            }
        }
        file.set_len(fits - 10)?;
        assert!(target.write_line("event=process_started").is_err());
        assert_eq!(file.metadata()?.len(), fits - 10);
        std::fs::remove_dir_all(directory)
    }

    #[test]
    fn segment_names_parse_only_canonical_hours() {
        assert_eq!(segment_hour("arcd-17.log"), Some(17));
        assert_eq!(segment_hour("arcd-0.log"), Some(0));
        assert_eq!(segment_hour("arcd-.log"), None);
        assert_eq!(segment_hour("arcd-1a.log"), None);
        assert_eq!(segment_hour("other-1.log"), None);
        assert_eq!(segment_hour("arcd-1.txt"), None);
        assert_eq!(
            segment_hour("arcd-999999999999999999999.log"),
            None,
            "21 digits never fit u64"
        );
    }

    #[test]
    fn the_file_target_appends_within_an_hour_and_retires_older_segments() -> io::Result<()> {
        let directory = std::env::temp_dir().join(format!(
            "arcd-log-target-{}-{}",
            std::process::id(),
            CorrelationSource::new(7).next().get()
        ));
        std::fs::create_dir_all(&directory)?;
        let mut target = FileLogTarget::new(directory.clone());
        assert!(
            target.write_line("early").is_err(),
            "no segment is open yet"
        );
        target.open_segment(1)?;
        target.write_line("one")?;
        target.open_segment(1)?;
        target.write_line("two")?;
        target.open_segment(2)?;
        target.write_line("three")?;
        std::fs::write(directory.join("unrelated.txt"), b"keep")?;
        assert!(target.retire_before(2, 64)?);
        assert!(target.retire_before(2, 64)?);
        let remaining = std::fs::read_to_string(directory.join("arcd-2.log"))?;
        assert_eq!(remaining, "three\n");
        assert!(!directory.join("arcd-1.log").exists());
        assert!(directory.join("unrelated.txt").exists());
        assert!(remove_segment(&directory.join("arcd-9.log")).is_ok_and(|removed| !removed));
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn file_retention_cursor_resumes_after_the_entry_bound() -> io::Result<()> {
        let directory = std::env::temp_dir().join(format!(
            "arcd-log-cursor-{}-{}",
            std::process::id(),
            CorrelationSource::new(8).next().get()
        ));
        std::fs::create_dir_all(&directory)?;
        for hour in 0..3 {
            std::fs::write(
                directory.join(format!("{SEGMENT_PREFIX}{hour}{SEGMENT_SUFFIX}")),
                b"old\n",
            )?;
        }
        let mut target = FileLogTarget::new(directory.clone());
        assert!(!target.retire_before_bounded(3, 64, 2)?);
        assert_eq!(std::fs::read_dir(&directory)?.count(), 1);
        assert!(target.retire_before_bounded(3, 64, 2)?);
        assert_eq!(std::fs::read_dir(&directory)?.count(), 0);
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn writer_schedules_bounded_retention_until_the_pass_completes() {
        let mut target = MemoryTarget::new();
        for hour in 0..130 {
            target.segments.insert(hour, Vec::new());
        }
        let (mut writer, _handle) = writer(target, 1);
        assert!(!writer.handle_item(LogQueueItem::Event(event(
            LogEventCode::ProcessStarted,
            Severity::Info,
            200 * SECONDS_PER_HOUR,
        ))));
        assert_eq!(
            writer
                .target
                .segments
                .keys()
                .filter(|hour| **hour < 200)
                .count(),
            66
        );
        let mut continuations = 0_usize;
        while let Ok(item) = writer.receiver.try_recv() {
            assert!(matches!(&item, LogQueueItem::ContinueRetention));
            continuations = continuations.saturating_add(1);
            assert!(!writer.handle_item(item));
        }
        assert_eq!(continuations, 2);
        assert_eq!(
            writer.target.segments.keys().copied().collect::<Vec<_>>(),
            vec![200]
        );
        assert!(!writer.retention_pending);
    }

    #[test]
    fn a_lowered_live_retention_is_applied_without_waiting_for_rotation() {
        let (mut writer, handle) = writer(MemoryTarget::new(), 4);
        for hour in 0..4 {
            writer.write(&event(
                LogEventCode::ProcessStarted,
                Severity::Info,
                hour * SECONDS_PER_HOUR,
            ));
        }
        assert_eq!(
            writer.target.segments.keys().copied().collect::<Vec<_>>(),
            vec![0, 1, 2, 3]
        );
        handle.set_retention(LogRetention::hours(2).unwrap_or(LogRetention::DEFAULT));
        writer.write(&event(
            LogEventCode::ReloadApplied,
            Severity::Info,
            3 * SECONDS_PER_HOUR,
        ));
        assert_eq!(
            writer.target.segments.keys().copied().collect::<Vec<_>>(),
            vec![2, 3]
        );
    }

    #[tokio::test]
    async fn the_named_file_owner_creates_private_paths_flushes_and_joins() -> io::Result<()> {
        let data_directory = std::env::temp_dir().join(format!(
            "arcd-log-owner-{}-{}",
            std::process::id(),
            CorrelationSource::new(19).next().get()
        ));
        let mut builder = DirBuilder::new();
        builder.mode(LOG_DIRECTORY_MODE).create(&data_directory)?;
        let correlation = Arc::new(CorrelationSource::new(20));
        let log_directory = log_directory(&data_directory);
        prepare_log_directory(&log_directory).map_err(io::Error::other)?;
        let (owner, handle) = FileLogOwner::start(
            log_directory.clone(),
            LogRetention::DEFAULT,
            LogFilter::new(Severity::Info),
            server_id(),
            correlation,
        )?;
        assert_eq!(owner.thread_name(), Some(LOG_OWNER_THREAD_NAME));
        let directory_mode = std::fs::metadata(&log_directory)?.permissions().mode() & 0o777;
        assert_eq!(directory_mode, LOG_DIRECTORY_MODE);
        assert!(handle.try_emit(event(
            LogEventCode::ProcessStarted,
            Severity::Info,
            2 * SECONDS_PER_HOUR,
        )));
        owner
            .control()
            .flush()
            .await
            .map_err(|_| io::Error::other("flush failed"))?;
        let segment = log_directory.join("arcd-2.log");
        assert!(std::fs::read_to_string(&segment)?.contains("event=process_started"));
        assert_eq!(
            std::fs::metadata(&segment)?.permissions().mode() & 0o777,
            LOG_SEGMENT_MODE
        );
        drop(handle);
        let mut shutdown = owner.into_shutdown();
        shutdown
            .start()
            .map_err(|_| io::Error::other("shutdown start failed"))?;
        assert_eq!(
            shutdown
                .thread
                .as_ref()
                .and_then(|thread| thread.thread().name()),
            Some(LOG_SHUTDOWN_THREAD_NAME)
        );
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            loop {
                if let Some(result) = shutdown.try_complete() {
                    break result;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(|_| io::Error::other("shutdown timed out"))?
        .map_err(|_| io::Error::other("shutdown failed"))?;
        assert_eq!(shutdown.try_complete(), Some(Ok(())));
        assert!(shutdown.start().is_ok(), "completed shutdown is idempotent");
        std::fs::remove_dir_all(data_directory)?;
        Ok(())
    }

    /// The check before a start says the same as the start, and creates nothing.
    #[test]
    fn a_log_directory_is_created_or_has_to_belong_to_the_relay_alone() -> io::Result<()> {
        let data_directory = scratch_directory("mode")?;
        let logs = log_directory(&data_directory);
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        };
        assert_eq!(check_log_directory(&logs), Ok(()));
        assert!(!logs.exists());
        mode(&data_directory, 0o500)?;
        assert_eq!(
            check_log_directory(&logs),
            Err((data_directory.clone(), FileFault::Refused))
        );
        assert_eq!(prepare_log_directory(&logs), Err(FileFault::Refused));
        mode(&data_directory, 0o700)?;
        assert_eq!(prepare_log_directory(&logs), Ok(()));
        assert_eq!(check_log_directory(&logs), Ok(()));

        let refused = |fault| {
            assert_eq!(check_log_directory(&logs), Err((logs.clone(), fault)));
            assert_eq!(prepare_log_directory(&logs), Err(fault));
        };
        mode(&logs, 0o750)?;
        refused(FileFault::WrongMode(0o700));
        std::fs::remove_dir_all(&logs)?;
        std::fs::write(&logs, b"not a directory")?;
        refused(FileFault::WrongKind);
        std::fs::remove_dir_all(data_directory)?;
        Ok(())
    }

    fn scratch_directory(name: &str) -> io::Result<PathBuf> {
        let directory =
            std::env::temp_dir().join(format!("arcd-log-{name}-{}", std::process::id()));
        let _cleaned = std::fs::remove_dir_all(&directory);
        DirBuilder::new()
            .mode(LOG_DIRECTORY_MODE)
            .create(&directory)?;
        Ok(directory)
    }

    #[test]
    fn segments_must_be_private_regular_files() -> io::Result<()> {
        let directory = scratch_directory("segments")?;
        let mut target = FileLogTarget::new(directory.clone());
        let broad = directory.join("arcd-1.log");
        std::fs::File::create(&broad)?;
        std::fs::set_permissions(&broad, std::fs::Permissions::from_mode(0o644))?;
        assert!(
            target.open_segment(1).is_err(),
            "a broad segment is refused"
        );
        let real = directory.join("real.log");
        std::fs::File::create(&real)?;
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(LOG_SEGMENT_MODE))?;
        std::os::unix::fs::symlink(&real, directory.join("arcd-2.log"))?;
        assert!(
            target.open_segment(2).is_err(),
            "a linked segment is refused"
        );
        target.open_segment(3)?;
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn a_retention_scan_without_a_deletion_or_entry_budget_makes_no_progress() -> io::Result<()> {
        let directory = scratch_directory("retention")?;
        std::fs::File::create(directory.join("arcd-1.log"))?;
        let mut cursor = RetentionCursor {
            oldest_kept: 5,
            entries: std::fs::read_dir(&directory)?,
        };
        assert!(!scan_retention_cursor(&mut cursor, 0, 10)?);
        assert!(!scan_retention_cursor(&mut cursor, 10, 0)?);
        assert!(scan_retention_cursor(&mut cursor, 10, 10)?);
        assert!(!directory.join("arcd-1.log").exists());
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }
}
