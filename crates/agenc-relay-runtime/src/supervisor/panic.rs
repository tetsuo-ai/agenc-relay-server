//! Panic containment.
//!
//! A panic is a bug, not a protocol outcome. The installed hook renders one
//! body-free crash event, which carries only the closed common fields, and
//! terminates the process. The default panic message is not printed because
//! a payload could carry input bytes.
//!
//! The one exception is code that `contain` runs.

use std::cell::Cell;
use std::io::{self, Write as _};
use std::panic::{AssertUnwindSafe, catch_unwind};

use agenc_relay_types::{ServerId, UtcSecond, WallClock};

use crate::observe::events::{CorrelationSource, LogEvent, LogEventCode, Severity};
use crate::sync::Arc;

/// The exit status after a panic: `EX_SOFTWARE`.
pub const CRASH_EXIT_CODE: i32 = 70;

thread_local! {
    /// Whether a panic on this thread is caught by [`contain`].
    static IS_CONTAINED: Cell<bool> = const { Cell::new(false) };
}

/// Runs code in which a library reads what strangers have sent. Should it
/// panic over that, the relay goes on, and the result is `None`. Otherwise
/// everybody who finds such a bug could stop the relay. The code must not
/// change anything that is used afterwards.
pub(crate) fn contain<T>(work: impl FnOnce() -> T) -> Option<T> {
    IS_CONTAINED.set(true);
    let result = catch_unwind(AssertUnwindSafe(work));
    IS_CONTAINED.set(false);
    result.ok()
}

/// Renders the crash event and terminates the process.
pub struct CrashReporter {
    server_id: ServerId,
    correlation: Arc<CorrelationSource>,
    clock: Arc<dyn WallClock + Send + Sync>,
    fallback: UtcSecond,
    exit: fn(i32),
}

impl CrashReporter {
    /// Creates a reporter; the wall clock must be readable once so a later
    /// clock failure cannot suppress the crash event.
    pub fn new(
        server_id: ServerId,
        correlation: Arc<CorrelationSource>,
        clock: Arc<dyn WallClock + Send + Sync>,
        exit: fn(i32),
    ) -> Option<Self> {
        let fallback = clock.utc_now().ok()?;
        Some(Self {
            server_id,
            correlation,
            clock,
            fallback,
            exit,
        })
    }

    /// Renders the body-free crash event.
    #[must_use]
    pub fn crash_event(&self) -> LogEvent {
        let now = self.clock.utc_now().unwrap_or(self.fallback);
        LogEvent::new(
            LogEventCode::Crash,
            Severity::Critical,
            now,
            self.server_id,
            self.correlation.next(),
        )
    }

    /// Reports one crash to standard error, if that is possible, and terminates.
    pub fn report_and_exit(&self) {
        let _written = writeln!(io::stderr(), "{}", self.crash_event());
        (self.exit)(CRASH_EXIT_CODE);
    }

    /// Installs the process panic hook.
    pub fn install(self) {
        std::panic::set_hook(Box::new(move |_| {
            if !IS_CONTAINED.get() {
                self.report_and_exit();
            }
        }));
    }
}

/// Terminates the process with `code`; the production exit function.
pub fn exit_process(code: i32) -> ! {
    std::process::exit(code)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agenc_relay_types::{ClockError, UtcMillisecond};

    use super::*;

    struct FixedClock(Result<UtcMillisecond, ClockError>);

    impl WallClock for FixedClock {
        fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
            self.0
        }
    }

    fn server_id() -> ServerId {
        ServerId::from_bytes([7; 16])
    }

    #[test]
    fn the_crash_event_carries_only_closed_fields() -> Result<(), ClockError> {
        let now = UtcMillisecond::from_unix_milliseconds(1_700_000_000_999);
        let reporter = CrashReporter::new(
            server_id(),
            Arc::new(CorrelationSource::new(5)),
            Arc::new(FixedClock(Ok(now))),
            |_| {},
        )
        .ok_or(ClockError::Unavailable)?;
        let rendered = reporter.crash_event().to_string();
        assert!(rendered.starts_with("event=crash severity=critical utc=1700000000 "));
        assert!(!rendered.contains("panicked"));
        assert_eq!(CRASH_EXIT_CODE, 70);
        Ok(())
    }

    #[test]
    fn only_a_contained_panic_does_not_end_the_relay() -> Result<(), ClockError> {
        static EXITS: AtomicUsize = AtomicUsize::new(0);
        let exits = || EXITS.load(Ordering::SeqCst);
        let reporter = CrashReporter::new(
            server_id(),
            Arc::new(CorrelationSource::new(5)),
            Arc::new(FixedClock(Ok(UtcMillisecond::from_unix_milliseconds(1)))),
            |_| {
                EXITS.fetch_add(1, Ordering::SeqCst);
            },
        );
        reporter.ok_or(ClockError::Unavailable)?.install();
        let fail = || -> u8 { panic!("a bug") };

        assert_eq!(contain(|| 1), Some(1));
        assert_eq!(contain(fail), None);
        assert_eq!(exits(), 0);
        assert!(catch_unwind(fail).is_err());
        assert_eq!(exits(), 1);
        // The section of one thread says nothing about the others.
        assert_eq!(
            contain(|| std::thread::spawn(fail).join().is_err()),
            Some(true)
        );
        assert_eq!(exits(), 2);
        let _own_hook = std::panic::take_hook();
        Ok(())
    }

    /// The code is then all that says what has happened.
    #[test]
    fn a_crash_has_its_exit_code_even_if_it_cannot_be_reported() -> std::io::Result<()> {
        const CRASHES: &str = "AGENC_RELAY_TEST_CRASHES";
        if std::env::var_os(CRASHES).is_some() {
            let reporter = CrashReporter::new(
                server_id(),
                Arc::new(CorrelationSource::new(5)),
                Arc::new(FixedClock(Ok(UtcMillisecond::from_unix_milliseconds(1)))),
                |code| exit_process(code),
            );
            reporter.ok_or(std::io::ErrorKind::Other)?.install();
            panic!("a bug");
        }
        let name =
            "supervisor::panic::tests::a_crash_has_its_exit_code_even_if_it_cannot_be_reported";
        let full = File::options().write(true).open("/dev/full")?;
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", name, "--nocapture"])
            .env(CRASHES, "yes")
            .stdout(Stdio::null())
            .stderr(full)
            .status()?;
        assert_eq!(status.code(), Some(70), "{status}");
        Ok(())
    }

    #[test]
    fn an_unreadable_clock_blocks_installation_and_a_later_failure_uses_the_fallback()
    -> Result<(), ClockError> {
        assert!(
            CrashReporter::new(
                server_id(),
                Arc::new(CorrelationSource::new(1)),
                Arc::new(FixedClock(Err(ClockError::Unavailable))),
                |_| {},
            )
            .is_none()
        );
        struct FlakyClock {
            first: std::sync::atomic::AtomicBool,
            now: UtcMillisecond,
        }
        impl WallClock for FlakyClock {
            fn utc_milliseconds(&self) -> Result<UtcMillisecond, ClockError> {
                if self.first.swap(false, std::sync::atomic::Ordering::SeqCst) {
                    Ok(self.now)
                } else {
                    Err(ClockError::Unavailable)
                }
            }
        }
        let reporter = CrashReporter::new(
            server_id(),
            Arc::new(CorrelationSource::new(1)),
            Arc::new(FlakyClock {
                first: std::sync::atomic::AtomicBool::new(true),
                now: UtcMillisecond::from_unix_milliseconds(1_700_000_001_000),
            }),
            |_| {},
        )
        .ok_or(ClockError::Unavailable)?;
        assert!(reporter.crash_event().to_string().contains("1700000001"));
        reporter.report_and_exit();
        Ok(())
    }
}
