//! Writes the log, one file for every hour, and deletes the old ones.
//!
//! Nobody waits for the log. An event that finds no room in the queue, or that cannot be written,
//! is missing, and a later line says how many are.

use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{
    DirBuilderExt as _, FileExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use agenc_relay_config::{FileFault, check_own_directory, check_private_directory};
use agenc_relay_types::{ServerId, UtcSecond};
use tokio::sync::{mpsc, oneshot};

use crate::RuntimeError;
use crate::observe::events::{
    CorrelationSource, CountBucket, LogEvent, LogEventCode, LogSubject, Severity,
};
use crate::sync::Arc;

/// How many events can wait to be written.
const LOG_QUEUE_CAPACITY: usize = 1_024;
/// How many lines of one minute may say the same. Strangers can cause lines as fast as they can
/// connect, and must not fill the disk with them.
const MAX_SAME_LINES_PER_MINUTE: u32 = 1_000;
/// There is one file for so much time.
pub const SECONDS_PER_HOUR: u64 = 3_600;
const SEGMENT_PREFIX: &str = "arcd-";
const SEGMENT_SUFFIX: &str = ".log";
/// The modes with which the log directory and its files are created.
const LOG_DIRECTORY_MODE: u32 = 0o700;
const LOG_SEGMENT_MODE: u32 = 0o600;
const LOG_OWNER_THREAD_NAME: &str = "arcd-log";

/// With this, the parts of the relay write to the log.
#[derive(Clone)]
pub struct LogHandle {
    sender: mpsc::Sender<LogQueueItem>,
    /// How many events have found no room in the queue.
    dropped: Arc<AtomicU64>,
    /// For how many hours a file is kept.
    retention: Arc<AtomicU64>,
}

impl LogHandle {
    /// Hands an event over, and says whether there was room for it.
    pub fn try_emit(&self, event: LogEvent) -> bool {
        let queued = self.sender.try_send(LogQueueItem::Event(event));
        if matches!(queued, Err(mpsc::error::TrySendError::Full(_))) {
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
        queued.is_ok()
    }

    /// Changes for how many hours a file is kept.
    pub fn set_retention(&self, hours: u64) {
        self.retention.store(hours, Ordering::Release);
    }

    /// Says how late it is, for what the log has to do also if nothing happens.
    pub fn tell_time(&self, now: UtcSecond) {
        // If there is no room, the events in the queue say it too.
        let _is_queued = self.sender.try_send(LogQueueItem::Time(now));
    }
}

enum LogQueueItem {
    Event(LogEvent),
    Time(UtcSecond),
    /// Wants to hear when everything before it is written.
    Flush(oneshot::Sender<()>),
    /// Nothing comes after this.
    Stop,
}

/// Where the lines go.
pub trait LogTarget: Send {
    /// Goes on with the file of this hour, or creates it.
    fn open_segment(&mut self, hour: u64) -> io::Result<()>;

    /// Adds a line to the open file, or nothing if that fails.
    fn write_line(&mut self, line: &str) -> io::Result<()>;

    /// Deletes the files of all hours before this one.
    fn delete_before(&mut self, hour: u64);
}

/// Turns the events in the queue into lines.
pub struct LogWriter<T: LogTarget> {
    receiver: mpsc::Receiver<LogQueueItem>,
    target: T,
    retention: Arc<AtomicU64>,
    /// The hour and the retention for which the old files have been deleted.
    deleted_for: Option<(u64, u64)>,
    current_hour: Option<u64>,
    dropped: Arc<AtomicU64>,
    /// Events that are not in the log, as long as it does not say so.
    missing: u64,
    server_id: ServerId,
    correlation: Arc<CorrelationSource>,
    /// When the last event happened, and how often each line came in its minute.
    last_second: UtcSecond,
    lines: Vec<(LogSubject, u32)>,
    /// The minute in which the log last said that events are missing.
    reported_minute: Option<u64>,
}

impl<T: LogTarget> LogWriter<T> {
    /// Creates the writer, and what the others write with. Files are kept for so many hours.
    #[must_use]
    pub fn start(
        target: T,
        retention: u64,
        server_id: ServerId,
        correlation: Arc<CorrelationSource>,
    ) -> (Self, LogHandle) {
        let (sender, receiver) = mpsc::channel(LOG_QUEUE_CAPACITY);
        let dropped = Arc::new(AtomicU64::new(0));
        let retention = Arc::new(AtomicU64::new(retention));
        let handle = LogHandle {
            sender,
            dropped: Arc::clone(&dropped),
            retention: Arc::clone(&retention),
        };
        let writer = Self {
            receiver,
            target,
            retention,
            deleted_for: None,
            current_hour: None,
            dropped,
            missing: 0,
            server_id,
            correlation,
            last_second: UtcSecond::from_unix_seconds(0),
            lines: Vec::new(),
            reported_minute: None,
        };
        (writer, handle)
    }

    /// Writes until the relay stops.
    fn run_blocking(mut self) {
        while let Some(item) = self.receiver.blocking_recv() {
            self.handle_item(item);
        }
        self.finish();
    }

    /// Writes until nobody has the handle any more, and returns what is written.
    #[cfg(test)]
    pub(crate) async fn run(mut self) -> T {
        while let Some(item) = self.receiver.recv().await {
            self.handle_item(item);
        }
        self.finish();
        self.target
    }

    fn handle_item(&mut self, item: LogQueueItem) {
        match item {
            LogQueueItem::Event(event) => {
                self.write(&event);
                self.report_missing(event.utc_second());
            }
            LogQueueItem::Time(now) => {
                self.delete_old_files(hour_of(now));
                self.report_missing(now);
            }
            LogQueueItem::Flush(waiter) => {
                let _is_heard = waiter.send(());
            }
            // What is in the queue already is still written.
            LogQueueItem::Stop => self.receiver.close(),
        }
    }

    /// No other line comes that could say later how many events are missing.
    fn finish(&mut self) {
        self.reported_minute = None;
        self.report_missing(self.last_second);
    }

    fn write(&mut self, event: &LogEvent) {
        if self.comes_too_often(event) || self.try_write(event).is_err() {
            self.missing = self.missing.saturating_add(1);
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

    /// Old files go first, because a full disk may have no room for a new one.
    fn try_write(&mut self, event: &LogEvent) -> io::Result<()> {
        let hour = hour_of(event.utc_second());
        self.delete_old_files(hour);
        if self.current_hour != Some(hour) {
            self.target.open_segment(hour)?;
            self.current_hour = Some(hour);
        }
        self.target.write_line(&event.to_string())
    }

    /// Does this once in every hour, and again if the operator has changed the retention.
    fn delete_old_files(&mut self, hour: u64) {
        let retention = self.retention.load(Ordering::Acquire);
        if self.deleted_for != Some((hour, retention)) {
            self.deleted_for = Some((hour, retention));
            self.target
                .delete_before(hour.saturating_sub(retention.saturating_sub(1)));
        }
    }

    /// Says how many events are missing, at most once a minute. If this cannot be written either,
    /// the next report does.
    fn report_missing(&mut self, utc_second: UtcSecond) {
        let dropped = self.dropped.swap(0, Ordering::AcqRel);
        self.missing = self.missing.saturating_add(dropped);
        let minute = Some(minute_of(utc_second));
        if self.missing == 0 || self.reported_minute == minute {
            return;
        }
        let event = LogEvent::new(
            LogEventCode::LogDropped,
            Severity::Warning,
            utc_second,
            self.server_id,
            self.correlation.next(),
        )
        .with_count(CountBucket::from_count(self.missing));
        if self.try_write(&event).is_ok() {
            self.missing = 0;
            self.reported_minute = minute;
        }
    }
}

fn minute_of(utc_second: UtcSecond) -> u64 {
    utc_second.get() / 60
}

fn hour_of(utc_second: UtcSecond) -> u64 {
    utc_second.get() / SECONDS_PER_HOUR
}

/// The files of the log in their directory.
struct FileLogTarget {
    directory: PathBuf,
    open: Option<File>,
}

impl FileLogTarget {
    const fn new(directory: PathBuf) -> Self {
        Self {
            directory,
            open: None,
        }
    }

    fn segment_path(&self, hour: u64) -> PathBuf {
        self.directory
            .join(format!("{SEGMENT_PREFIX}{hour}{SEGMENT_SUFFIX}"))
    }
}

/// Waits for the log.
#[derive(Clone)]
pub struct FileLogControl {
    sender: mpsc::Sender<LogQueueItem>,
}

impl FileLogControl {
    /// Waits until everything that the log has been told so far is written.
    pub async fn flush(&self) -> Result<(), RuntimeError> {
        let (waiter, written) = oneshot::channel();
        let queued = self.sender.send(LogQueueItem::Flush(waiter)).await;
        queued.map_err(|_| RuntimeError::Cancelled)?;
        written.await.map_err(|_| RuntimeError::Cancelled)
    }
}

/// The thread that writes the log files.
pub struct FileLogOwner {
    control: FileLogControl,
    thread: JoinHandle<()>,
}

impl FileLogOwner {
    /// Starts the thread. [`prepare_log_directory`] has checked the directory.
    pub fn start(
        directory: PathBuf,
        retention: u64,
        server_id: ServerId,
        correlation: Arc<CorrelationSource>,
    ) -> io::Result<(Self, LogHandle)> {
        let target = FileLogTarget::new(directory);
        let (writer, handle) = LogWriter::start(target, retention, server_id, correlation);
        let control = FileLogControl {
            sender: handle.sender.clone(),
        };
        let thread = thread::Builder::new()
            .name(LOG_OWNER_THREAD_NAME.to_owned())
            .spawn(move || writer.run_blocking())?;
        Ok((Self { control, thread }, handle))
    }

    /// Returns what the shutdown waits with.
    #[must_use]
    pub fn control(&self) -> FileLogControl {
        self.control.clone()
    }

    /// Tells the thread to end, and says whether it has. The caller asks again until then,
    /// because the disk can take its time.
    pub fn try_stop(&self) -> bool {
        let has_ended = self.thread.is_finished();
        if !has_ended {
            // If there is no room, the next call has some.
            let _is_told = self.control.sender.try_send(LogQueueItem::Stop);
        }
        has_ended
    }
}

impl Drop for FileLogOwner {
    /// When a start fails, what the log has been told until then is still written.
    fn drop(&mut self) {
        while !self.try_stop() {
            thread::sleep(Duration::from_millis(1));
        }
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

/// The hour in the name of a log file. Other files have none.
fn segment_hour(name: &str) -> Option<u64> {
    let digits = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    let is_number = digits.bytes().all(|byte| byte.is_ascii_digit());
    digits.parse().ok().filter(|_| is_number)
}

impl LogTarget for FileLogTarget {
    fn open_segment(&mut self, hour: u64) -> io::Result<()> {
        let path = self.segment_path(hour);
        let file = OpenOptions::new()
            .read(true)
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
        file.set_len(complete_lines(&file)?)?;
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

    fn delete_before(&mut self, hour: u64) {
        let Ok(entries) = std::fs::read_dir(&self.directory) else {
            return;
        };
        for entry in entries.flatten() {
            let age = entry.file_name().to_str().and_then(segment_hour);
            if age.is_some_and(|age| age < hour) {
                // What stays is tried again in an hour.
                let _is_deleted = std::fs::remove_file(entry.path());
            }
        }
    }
}

/// How many bytes the lines of a file have that are complete. If the power has failed, the file can
/// end with a part of a line, or with zeros in the place of the last ones.
fn complete_lines(file: &File) -> io::Result<u64> {
    const PIECE: u64 = 4_096;
    let mut end = file.metadata()?.len();
    while end > 0 {
        let start = end.saturating_sub(PIECE);
        let mut piece = vec![0; usize::try_from(end - start).unwrap_or(0)];
        file.read_exact_at(&mut piece, start)?;
        if let Some(last) = piece.iter().rposition(|byte| *byte == b'\n') {
            return Ok(start + last as u64 + 1);
        }
        end = start;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::observe::events::{AccountRefusalReason, PublicErrorCode};
    use crate::purpose::ListenerPurpose;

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

        fn delete_before(&mut self, hour: u64) {
            self.segments.retain(|segment, _| *segment >= hour);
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
        let correlation = Arc::new(CorrelationSource::new(100));
        LogWriter::start(target, retention, server_id(), correlation)
    }

    #[tokio::test]
    async fn every_hour_has_a_file_that_is_deleted_when_it_is_too_old() {
        let (writer, handle) = writer(MemoryTarget::new(), 2);
        assert!(handle.try_emit(event(LogEventCode::ProcessStarted, Severity::Info, 10)));
        assert!(handle.try_emit(event(LogEventCode::ListenerOpened, Severity::Info, 3_599)));
        assert!(handle.try_emit(event(LogEventCode::ListenerOpened, Severity::Info, 3_600)));
        assert!(handle.try_emit(event(LogEventCode::ListenerClosed, Severity::Info, 7_200)));
        assert!(handle.try_emit(event(LogEventCode::ShutdownStop, Severity::Info, 10_800)));
        drop(handle);
        let target = writer.run().await;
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
    async fn events_that_find_no_room_are_counted_and_the_log_says_so_once() {
        let (writer, handle) = writer(MemoryTarget::new(), 24);
        let admitted = |second| event(LogEventCode::ConnectionAdmitted, Severity::Info, second);
        for second in 0..LOG_QUEUE_CAPACITY as u64 {
            assert!(handle.try_emit(admitted(second)));
        }
        assert!(!handle.try_emit(admitted(2_000)));
        assert!(!handle.try_emit(admitted(2_000)));
        drop(handle);
        let target = writer.run().await;
        let lines = target.segments.get(&0).cloned().unwrap_or_default();
        let dropped = lines.iter().filter(|line| line.contains("log_dropped"));
        let dropped = dropped.collect::<Vec<_>>();
        assert_eq!(dropped.len(), 1, "{dropped:?}");
        assert!(dropped[0].starts_with("event=log_dropped severity=warning utc=0 "));
        assert!(dropped[0].contains(" count=le_10 "));
    }

    #[test]
    fn an_event_after_the_end_of_the_log_is_not_counted() {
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
            writer.handle_item(LogQueueItem::Event(refused));
        }
        writer.finish();
        let lines = writer.target.segments.get(&0).cloned().unwrap_or_default();
        let dropped = lines.iter().filter(|line| line.contains("log_dropped"));
        let counts = dropped.map(|line| line.contains(" utc=7 ") && line.contains(" count=le_10 "));
        assert_eq!(counts.collect::<Vec<_>>(), [false, true]);
    }

    /// Otherwise the log would say too little until something else happens, perhaps for days.
    #[test]
    fn the_log_says_within_a_minute_how_many_lines_are_missing() {
        let (mut writer, _handle) = writer(MemoryTarget::new(), 24);
        for _ in 0..MAX_SAME_LINES_PER_MINUTE + 3 {
            let refused = event(LogEventCode::ConnectionRefused, Severity::Warning, 7);
            writer.handle_item(LogQueueItem::Event(refused));
        }
        for second in [59, 67, 127] {
            writer.handle_item(LogQueueItem::Time(UtcSecond::from_unix_seconds(second)));
        }
        let lines = writer.target.segments.get(&0).cloned().unwrap_or_default();
        let dropped = lines.iter().filter(|line| line.contains("log_dropped"));
        let counts = dropped.map(|line| {
            let fields = line.split(' ');
            let told =
                fields.filter(|field| field.starts_with("utc=") || field.starts_with("count="));
            told.collect::<Vec<_>>().join(" ")
        });
        assert_eq!(
            counts.collect::<Vec<_>>(),
            ["utc=7 count=le_1", "utc=67 count=le_10"]
        );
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
    fn only_the_name_of_a_log_file_has_an_hour() {
        assert_eq!(segment_hour("arcd-17.log"), Some(17));
        assert_eq!(segment_hour("arcd-0.log"), Some(0));
        assert_eq!(segment_hour("arcd-.log"), None);
        assert_eq!(segment_hour("arcd-1a.log"), None);
        assert_eq!(segment_hour("arcd-+1.log"), None);
        assert_eq!(segment_hour("other-1.log"), None);
        assert_eq!(segment_hour("arcd-1.txt"), None);
        assert_eq!(segment_hour("arcd-18446744073709551616.log"), None);
    }

    #[test]
    fn the_file_target_appends_within_an_hour_and_retires_older_segments() -> io::Result<()> {
        let directory = scratch_directory("target")?;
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
        target.delete_before(2);
        let remaining = std::fs::read_to_string(directory.join("arcd-2.log"))?;
        assert_eq!(remaining, "three\n");
        assert!(!directory.join("arcd-1.log").exists());
        assert!(directory.join("unrelated.txt").exists());
        std::fs::remove_dir_all(&directory)?;
        Ok(())
    }

    #[test]
    fn a_segment_goes_on_after_its_last_complete_line() -> io::Result<()> {
        let directory = scratch_directory("end")?;
        let mut target = FileLogTarget::new(directory.clone());
        let zeros = "\0".repeat(10_000);
        let long = format!("{}\n", "x".repeat(9_000));
        for (hour, before, kept) in [
            (1, "one\ntwo\n", "one\ntwo\n"),
            (2, "one\nhalf of a li", "one\n"),
            (3, &*format!("one\n{zeros}"), "one\n"),
            (4, &*format!("{long}half{zeros}"), &*long),
            (5, &*zeros, ""),
            (6, "", ""),
        ] {
            let path = directory.join(format!("arcd-{hour}.log"));
            target.open_segment(hour)?;
            std::fs::write(&path, before)?;
            target.open_segment(hour)?;
            target.write_line("next")?;
            let text = std::fs::read_to_string(&path)?;
            assert_eq!(text, format!("{kept}next\n"), "{hour}");
        }
        std::fs::remove_dir_all(&directory)
    }

    #[test]
    fn a_shorter_retention_takes_effect_at_once() {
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
        handle.set_retention(2);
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

    /// This makes room on a full disk.
    #[test]
    fn old_files_go_before_a_new_one_is_opened() {
        let mut full = MemoryTarget::new();
        full.segments.insert(1, Vec::new());
        full.fail_open = true;
        let (mut writer, _handle) = writer(full, 1);
        let later = 2 * SECONDS_PER_HOUR;
        writer.write(&event(LogEventCode::ProcessStarted, Severity::Info, later));
        assert!(writer.target.segments.is_empty());
    }

    #[tokio::test]
    async fn the_thread_writes_private_files_until_it_has_to_end() -> io::Result<()> {
        let data_directory = scratch_directory("owner")?;
        let log_directory = log_directory(&data_directory);
        prepare_log_directory(&log_directory).map_err(io::Error::other)?;
        let correlation = Arc::new(CorrelationSource::new(20));
        let (owner, handle) =
            FileLogOwner::start(log_directory.clone(), 24, server_id(), correlation)?;
        let happens = |code| event(code, Severity::Info, 2 * SECONDS_PER_HOUR);
        let segment = log_directory.join("arcd-2.log");
        assert!(handle.try_emit(happens(LogEventCode::ProcessStarted)));
        owner.control().flush().await.map_err(io::Error::other)?;
        assert!(std::fs::read_to_string(&segment)?.starts_with("event=process_started "));
        for (path, mode) in [
            (&log_directory, LOG_DIRECTORY_MODE),
            (&segment, LOG_SEGMENT_MODE),
        ] {
            let permissions = std::fs::metadata(path)?.permissions();
            assert_eq!(permissions.mode() & 0o777, mode, "{path:?}");
        }

        // The last lines are written, although nobody waits for them.
        assert!(handle.try_emit(happens(LogEventCode::ShutdownStop)));
        drop(owner);
        assert!(std::fs::read_to_string(&segment)?.contains("event=shutdown_stop "));
        assert!(!handle.try_emit(happens(LogEventCode::Crash)));
        std::fs::remove_dir_all(data_directory)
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
}
