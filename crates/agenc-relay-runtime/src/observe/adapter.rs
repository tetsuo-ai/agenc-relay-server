//! What the parts of the relay tell its log and its figures.

use std::io;

use agenc_relay_config::SchemaKey;
use agenc_relay_storage::StorageError;
use agenc_relay_types::{MonotonicClock as _, ServerId, WallClock as _};
use rustix::io::Errno;

use crate::RuntimeError;
use crate::admission::OverloadClass;
use crate::clock::{SystemMonotonicClock, SystemWallClock};
use crate::connection::{AdmittedConnection, ConnectionExit};
use crate::federation::LinkCloseReason;
use crate::federation::owner::LinkSetupFailure;
use crate::listener::{ConnectionObserver, RefusalReason};
use crate::observe::events::{
    AccountRefusalReason, CorrelationSource, CountBucket, LogEvent, LogEventCode, PublicErrorCode,
    ReloadRefusalReason, Severity,
};
use crate::observe::log::{LogHandle, LogRetention};
use crate::observe::metrics::{Metrics, ResultClass, STATS_RATE_FIELDS, StatsRateField};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::CloseReason;
use crate::supervisor::ShutdownPhase;
use crate::sync::Arc;
use crate::tls::TlsHandshakeError;

/// One process-wide, input-free observer shared by runtime owners.
pub struct RuntimeObserver {
    server_id: ServerId,
    wall: SystemWallClock,
    monotonic: SystemMonotonicClock,
    correlation: Arc<CorrelationSource>,
    log: LogHandle,
    metrics: Arc<Metrics>,
}

impl RuntimeObserver {
    /// Binds the single process correlation source to logs and metrics.
    #[must_use]
    pub fn new(
        server_id: ServerId,
        monotonic: SystemMonotonicClock,
        correlation: Arc<CorrelationSource>,
        log: LogHandle,
        metrics: Arc<Metrics>,
    ) -> Self {
        Self {
            server_id,
            wall: SystemWallClock,
            monotonic,
            correlation,
            log,
            metrics,
        }
    }

    /// Records process startup without including a configuration path.
    pub fn process_started(&self) {
        self.emit(
            LogEventCode::ProcessStarted,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records successful storage recovery without exposing its path.
    pub fn storage_recovered(&self) {
        self.emit(
            LogEventCode::StorageRecovered,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records an indeterminate durable outcome before shutdown.
    pub fn storage_indeterminate(&self) {
        self.emit(
            LogEventCode::StorageIndeterminate,
            Severity::Critical,
            None,
            None,
            None,
        );
    }

    /// Records the StateCore startup acknowledgement.
    pub fn state_core_ready(&self) {
        self.emit(
            LogEventCode::StateCoreReady,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records one listener lifecycle edge under its closed purpose.
    pub fn listener_lifecycle(&self, purpose: ListenerPurpose, opened: bool) {
        self.emit(
            if opened {
                LogEventCode::ListenerOpened
            } else {
                LogEventCode::ListenerClosed
            },
            Severity::Info,
            Some(purpose),
            None,
            None,
        );
    }

    /// This relay and another one work together. The log never names the peer.
    pub fn link_established(&self) {
        let code = LogEventCode::FederationLinkEstablished;
        self.emit_event(code, Severity::Info, |event| {
            event.with_purpose(ListenerPurpose::Federation)
        });
    }

    /// A link to another relay has ended.
    pub fn link_closed(&self, reason: LinkCloseReason) {
        let severity = if reason.is_failure() {
            Severity::Warning
        } else {
            Severity::Info
        };
        self.emit_event(LogEventCode::FederationLinkClosed, severity, |event| {
            event
                .with_purpose(ListenerPurpose::Federation)
                .with_link_end(reason)
        });
    }

    /// This relay and another one have not come to work together.
    pub fn link_failed(&self, failure: LinkSetupFailure) {
        let code = LogEventCode::FederationLinkFailed;
        self.emit_event(code, Severity::Warning, |event| {
            event
                .with_purpose(ListenerPurpose::Federation)
                .with_link_failure(failure)
        });
    }

    /// Records one transition of the closed wall-clock trust state.
    pub fn clock_trust_changed(&self, trusted: bool) {
        self.emit(
            if trusted {
                LogEventCode::ClockTrusted
            } else {
                LogEventCode::ClockDistrusted
            },
            if trusted {
                Severity::Info
            } else {
                Severity::Warning
            },
            None,
            None,
            None,
        );
    }

    /// Records the fixed warning emitted when ordinary memory locking is unavailable.
    pub fn hardening_warning(&self) {
        self.emit(
            LogEventCode::HardeningWarning,
            Severity::Warning,
            None,
            None,
            None,
        );
    }

    /// What `STATS` shows of the figures that are kept here: how long the relay runs, how many
    /// clients and handshakes there are, and what happened in the last minute.
    pub(crate) fn figures(&self) -> ([u64; 3], [u64; STATS_RATE_FIELDS]) {
        let second = self.monotonic_second();
        let now = self.metrics.snapshot(second);
        ([second, now.live_clients, now.tls_handshakes], now.rates)
    }

    /// Counts a command of a client that has been dealt with.
    pub fn command_handled(&self, result: ResultClass) {
        self.record(StatsRateField::ClientCommands);
        match result {
            ResultClass::Ok | ResultClass::Closed => {}
            ResultClass::Rejected => self.record(StatsRateField::ClientCommandsRejected),
            ResultClass::Busy => self.record(StatsRateField::ClientCommandsBusy),
            ResultClass::Error => self.record(StatsRateField::ClientCommandsFailed),
        }
    }

    /// Counts a login that has begun.
    pub fn login_started(&self) {
        self.record(StatsRateField::AuthenticationStarted);
    }

    /// Counts a login that was refused.
    pub fn login_rejected(&self) {
        self.record(StatsRateField::AuthenticationRejected);
    }

    /// Records that a batch is stored, and by how many bytes the database has grown.
    pub fn storage_batch(&self, bytes: u64) {
        self.emit(
            LogEventCode::StorageBatch,
            Severity::Info,
            None,
            None,
            Some(CountBucket::from_count(bytes)),
        );
    }

    /// Records that the storage has refused so many changes since the last line about it.
    pub fn storage_refused(&self, error: StorageError, changes: u64) {
        self.emit(
            LogEventCode::StorageRefused,
            Severity::Error,
            None,
            Some(PublicErrorCode::from_storage(error)),
            Some(CountBucket::from_count(changes)),
        );
    }

    /// Records that the storage takes changes again.
    pub fn storage_resumed(&self) {
        self.emit(
            LogEventCode::StorageResumed,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records that the storage could not read so often since the last line about it.
    pub fn storage_read_failed(&self, error: StorageError, reads: u64) {
        self.emit(
            LogEventCode::StorageReadFailed,
            Severity::Error,
            None,
            Some(PublicErrorCode::from_storage(error)),
            Some(CountBucket::from_count(reads)),
        );
    }

    /// Records that the storage refused an integrity checkpoint.
    pub fn integrity_checkpoint_refused(&self, error: StorageError) {
        self.emit(
            LogEventCode::IntegrityCheckpointRefused,
            Severity::Error,
            None,
            Some(PublicErrorCode::from_storage(error)),
            None,
        );
    }

    /// Records that the storage refused a checkpoint of the audit log.
    pub fn audit_checkpoint_refused(&self) {
        self.emit(
            LogEventCode::AuditCheckpointRefused,
            Severity::Error,
            None,
            Some(PublicErrorCode::StorageUnavailable),
            None,
        );
    }

    /// Records that the configuration was read again and is in effect.
    pub fn reload_applied(&self) {
        self.emit(
            LogEventCode::ReloadApplied,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records why a changed configuration does not come into effect, and the first setting that
    /// is to blame.
    pub fn reload_refused(&self, reason: ReloadRefusalReason, setting: Option<SchemaKey>) {
        self.emit_event(LogEventCode::ReloadRejected, Severity::Warning, |event| {
            event.with_reload_refusal(reason, setting)
        });
    }

    /// Publishes the validated live log-retention policy.
    pub fn set_log_retention(&self, hours: u64) -> Result<(), RuntimeError> {
        let retention = LogRetention::hours(hours)?;
        self.log.set_retention(retention);
        Ok(())
    }

    /// Records the check that refused one account or authentication request. The client
    /// reads the same bare failure for every check, so this event is the only place the
    /// operator can tell them apart.
    pub fn account_request_refused(&self, reason: AccountRefusalReason) {
        let code = LogEventCode::AccountRequestRefused;
        self.emit_event(code, Severity::Warning, |event| event.with_refusal(reason));
    }

    /// Records that rows of encrypted conversations cannot be read.
    pub fn conversation_rows_damaged(&self, count: u64) {
        self.emit(
            LogEventCode::ConversationRowsDamaged,
            Severity::Error,
            None,
            None,
            Some(CountBucket::from_count(count)),
        );
    }

    /// Records that the check of a request for encrypted conversations
    /// panicked.
    pub fn conversation_check_failed(&self) {
        self.emit(
            LogEventCode::ConversationCheckFailed,
            Severity::Error,
            None,
            None,
            None,
        );
    }

    /// Records that a command of an operator was carried out, or else that it was refused or has
    /// failed.
    pub fn admin_action(&self, is_done: bool) {
        let severity = if is_done {
            Severity::Info
        } else {
            self.record(StatsRateField::OperatorCommandsRejected);
            Severity::Warning
        };
        self.emit(LogEventCode::AdminAction, severity, None, None, None);
    }

    /// Records an administrative authentication result.
    pub fn admin_authentication(&self, purpose: ListenerPurpose, admitted: bool) {
        let code = if admitted {
            LogEventCode::AdminAuthenticated
        } else {
            LogEventCode::AdminRejected
        };
        let severity = if admitted {
            Severity::Info
        } else {
            Severity::Warning
        };
        let error = (!admitted).then_some(PublicErrorCode::AuthenticationFailed);
        self.emit(code, severity, Some(purpose), error, None);
    }

    /// Records a memory overload class transition.
    pub fn overload_transition(&self, class: OverloadClass) {
        let code = LogEventCode::OverloadClassChanged;
        self.emit_event(code, Severity::Warning, |event| event.with_class(class));
    }

    /// Records the beginning of one shutdown phase.
    pub fn shutdown_phase(&self, phase: ShutdownPhase) {
        let code = match phase {
            ShutdownPhase::Quiesce => LogEventCode::ShutdownQuiesce,
            ShutdownPhase::Drain => LogEventCode::ShutdownDrain,
            ShutdownPhase::Flush => LogEventCode::ShutdownFlush,
            ShutdownPhase::Stop => LogEventCode::ShutdownStop,
        };
        self.emit(code, Severity::Info, None, None, None);
    }

    fn monotonic_second(&self) -> u64 {
        self.monotonic.now().get() / 1_000
    }

    /// Counts what has just happened.
    fn record(&self, field: StatsRateField) {
        self.metrics.record(self.monotonic_second(), field);
    }

    fn emit(
        &self,
        code: LogEventCode,
        severity: Severity,
        purpose: Option<ListenerPurpose>,
        error: Option<PublicErrorCode>,
        count: Option<CountBucket>,
    ) {
        self.emit_event(code, severity, |mut event| {
            if let Some(purpose) = purpose {
                event = event.with_purpose(purpose);
            }
            if let Some(error) = error {
                event = event.with_error(error);
            }
            if let Some(count) = count {
                event = event.with_count(count);
            }
            event
        });
    }

    /// Writes one event. `complete` gives it what it has besides the common fields.
    fn emit_event(
        &self,
        code: LogEventCode,
        severity: Severity,
        complete: impl FnOnce(LogEvent) -> LogEvent,
    ) {
        let Ok(now) = self.wall.utc_now() else {
            return;
        };
        let event = LogEvent::new(code, severity, now, self.server_id, self.correlation.next());
        // If there is no room, the log itself says later how many events are missing.
        let _is_queued = self.log.try_emit(complete(event));
    }
}

impl ConnectionObserver for RuntimeObserver {
    fn listener_opened(&self, purpose: ListenerPurpose) {
        self.listener_lifecycle(purpose, true);
    }

    fn listener_closed(&self, purpose: ListenerPurpose) {
        self.listener_lifecycle(purpose, false);
    }

    fn accept_failed(&self) {
        self.record(StatsRateField::AcceptsFailed);
    }

    fn report_accept_failures(&self, purpose: ListenerPurpose, failures: u64, last: &io::Error) {
        self.emit(
            LogEventCode::AcceptFailed,
            Severity::Error,
            Some(purpose),
            Some(accept_error(last)),
            Some(CountBucket::from_count(failures)),
        );
    }

    fn tls_started(&self) {
        self.metrics.tls_started();
    }

    fn tls_finished(&self) {
        self.metrics.tls_finished();
    }

    fn admitted(&self, connection: &AdmittedConnection) {
        if connection.purpose.is_client() {
            self.metrics.client_admitted(self.monotonic_second());
        }
        self.emit(
            LogEventCode::ConnectionAdmitted,
            Severity::Info,
            Some(connection.purpose),
            None,
            None,
        );
    }

    fn admin_admitted(&self, purpose: ListenerPurpose) {
        self.emit(
            LogEventCode::ConnectionAdmitted,
            Severity::Info,
            Some(purpose),
            None,
            None,
        );
    }

    fn refused(&self, purpose: ListenerPurpose, reason: RefusalReason) {
        if purpose.is_client() {
            self.record(StatsRateField::ConnectionsRejected);
        }
        let (code, error) = refusal_event(reason);
        self.emit(code, Severity::Warning, Some(purpose), Some(error), None);
    }

    fn closed(&self, exit: &ConnectionExit) {
        if exit.purpose.is_client() {
            self.metrics.client_closed();
        }
        // The closed label makes a close after admission attributable from
        // the log alone; an orderly quit
        // carries none, and a close the daemon itself chose is a warning.
        let error = PublicErrorCode::from_close(exit.reason);
        let severity = match exit.reason {
            CloseReason::SessionEnded
            | CloseReason::EndedByOperator
            | CloseReason::TransportLoss
            | CloseReason::Shutdown => Severity::Info,
            CloseReason::Internal => Severity::Error,
            CloseReason::Refused
            | CloseReason::ProtocolError
            | CloseReason::SlowConsumer
            | CloseReason::ReadStall
            | CloseReason::WriteStall
            | CloseReason::Deadline
            | CloseReason::Overload => Severity::Warning,
        };
        self.emit(
            LogEventCode::ConnectionClosed,
            severity,
            Some(exit.purpose),
            error,
            None,
        );
    }
}

/// What the log says of an accept that failed.
fn accept_error(error: &io::Error) -> PublicErrorCode {
    match Errno::from_io_error(error) {
        // The relay, or the whole machine, has no more open files.
        Some(Errno::MFILE | Errno::NFILE) => PublicErrorCode::LimitExceeded,
        Some(Errno::NOMEM | Errno::NOBUFS) => PublicErrorCode::MemoryExhausted,
        Some(Errno::CONNABORTED) => PublicErrorCode::TransportLoss,
        _ => PublicErrorCode::Internal,
    }
}

const fn refusal_event(reason: RefusalReason) -> (LogEventCode, PublicErrorCode) {
    match reason {
        RefusalReason::TlsHandshake(
            TlsHandshakeError::AlpnMissing | TlsHandshakeError::AlpnMismatch,
        ) => (LogEventCode::AlpnRejected, PublicErrorCode::AlpnMismatch),
        RefusalReason::TlsHandshake(_) => (
            LogEventCode::TlsHandshakeFailed,
            PublicErrorCode::TlsFailure,
        ),
        RefusalReason::MemoryExhausted => (
            LogEventCode::MemoryExhausted,
            PublicErrorCode::MemoryExhausted,
        ),
        RefusalReason::Admission | RefusalReason::LinkOwner => (
            LogEventCode::ConnectionRefused,
            PublicErrorCode::AdmissionRefused,
        ),
        RefusalReason::GlobalCeiling | RefusalReason::TaskTree => (
            LogEventCode::ConnectionRefused,
            PublicErrorCode::LimitExceeded,
        ),
        RefusalReason::PeerCredentials
        | RefusalReason::ClientCertificate
        | RefusalReason::AdminOwner => (
            LogEventCode::ConnectionRefused,
            PublicErrorCode::AuthenticationFailed,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::events::CorrelationSource;
    use crate::observe::log::{LogFilter, LogRetention, LogTarget, LogWriter};
    use agenc_relay_admin::StatsSelector;
    use std::io;

    struct MemoryTarget(Vec<String>);

    impl LogTarget for MemoryTarget {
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

    fn observer() -> (Arc<RuntimeObserver>, LogWriter<MemoryTarget>) {
        let correlation = Arc::new(CorrelationSource::new(10));
        let (writer, log) = LogWriter::start(
            MemoryTarget(Vec::new()),
            LogRetention::DEFAULT,
            LogFilter::new(Severity::Debug),
            ServerId::from_bytes([3; 16]),
            Arc::clone(&correlation),
        );
        let observer = Arc::new(RuntimeObserver::new(
            ServerId::from_bytes([3; 16]),
            SystemMonotonicClock::start(),
            correlation,
            log,
            Arc::new(Metrics::new()),
        ));
        (observer, writer)
    }

    #[tokio::test]
    async fn listener_observation_never_formats_the_source() {
        let (observer, writer) = observer();
        let connection = AdmittedConnection {
            generation: crate::connection::ConnectionGeneration::new(1),
            purpose: ListenerPurpose::ClientTls,
            source: crate::state_core::inbox::SourceAddressKey::ipv4([127, 0, 0, 1]),
        };
        observer.admitted(&connection);
        observer.admin_admitted(ListenerPurpose::AdminLocal);
        drop(observer);
        let (target, failures) = writer.run().await;
        assert_eq!(failures, 0);
        assert_eq!(target.0.len(), 2);
        for line in target.0 {
            assert!(line.starts_with("event=connection_admitted "), "{line}");
            assert!(!line.contains("127.0.0.1"), "{line}");
        }
    }

    #[tokio::test]
    async fn every_close_after_admission_logs_its_closed_label_and_a_quit_logs_none() {
        let (observer, writer) = observer();
        let reasons = [
            CloseReason::SessionEnded,
            CloseReason::EndedByOperator,
            CloseReason::Refused,
            CloseReason::TransportLoss,
            CloseReason::ProtocolError,
            CloseReason::SlowConsumer,
            CloseReason::ReadStall,
            CloseReason::WriteStall,
            CloseReason::Deadline,
            CloseReason::Overload,
            CloseReason::Internal,
            CloseReason::Shutdown,
        ];
        for (index, reason) in reasons.into_iter().enumerate() {
            observer.closed(&ConnectionExit {
                generation: crate::connection::ConnectionGeneration::new(
                    u64::try_from(index).unwrap_or(0),
                ),
                purpose: ListenerPurpose::ClientTls,
                reason,
            });
        }
        drop(observer);
        let (target, failures) = writer.run().await;
        assert_eq!(failures, 0);
        let closed = target
            .0
            .iter()
            .filter(|line| line.contains("event=connection_closed"))
            .collect::<Vec<_>>();
        assert_eq!(closed.len(), reasons.len());
        let expected = [
            ("severity=info", None),
            ("severity=info", Some("error=ended_by_operator")),
            ("severity=warning", Some("error=admission_refused")),
            ("severity=info", Some("error=transport_loss")),
            ("severity=warning", Some("error=protocol_error")),
            ("severity=warning", Some("error=slow_consumer")),
            ("severity=warning", Some("error=read_stall")),
            ("severity=warning", Some("error=write_stall")),
            ("severity=warning", Some("error=deadline")),
            ("severity=warning", Some("error=memory_exhausted")),
            ("severity=error", Some("error=internal")),
            ("severity=info", Some("error=cancelled")),
        ];
        for (line, (severity, error)) in closed.iter().zip(expected) {
            assert!(line.contains(severity), "{line}");
            assert!(line.contains("purpose=client_tls"), "{line}");
            match error {
                Some(error) => assert!(line.contains(error), "{line}"),
                None => assert!(!line.contains("error="), "{line}"),
            }
        }
    }

    #[tokio::test]
    async fn a_listener_that_cannot_accept_is_counted_each_time_and_logged_with_its_cause()
    -> Result<(), RuntimeError> {
        let (observer, writer) = observer();
        let causes = [
            (Errno::MFILE, "error=limit_exceeded"),
            (Errno::NFILE, "error=limit_exceeded"),
            (Errno::NOBUFS, "error=memory_exhausted"),
            (Errno::NOMEM, "error=memory_exhausted"),
            (Errno::CONNABORTED, "error=transport_loss"),
            (Errno::INVAL, "error=internal"),
        ];
        for (cause, _) in causes {
            observer.accept_failed();
            observer.report_accept_failures(ListenerPurpose::ClientTls, 1_200, &cause.into());
        }
        assert_eq!(shown_rate(&observer, "accepts_failed_60s")?, 6);
        drop(observer);
        let (target, _) = writer.run().await;
        assert_eq!(target.0.len(), causes.len());
        for (line, (_, cause)) in target.0.iter().zip(causes) {
            let expected = format!(" purpose=client_tls {cause} count=le_10k ");
            assert!(line.starts_with("event=accept_failed severity=error "));
            assert!(line.contains(&expected), "{line}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_command_of_an_operator_counts_and_is_a_warning() -> Result<(), RuntimeError>
    {
        let (observer, writer) = observer();
        observer.admin_action(true);
        observer.command_handled(ResultClass::Rejected);
        let name = "operator_commands_rejected_60s";
        assert_eq!(shown_rate(&observer, name)?, 0);
        observer.admin_action(false);
        assert_eq!(shown_rate(&observer, name)?, 1);
        drop(observer);
        let (target, _) = writer.run().await;
        assert_eq!(target.0.len(), 2);
        for (line, severity) in target.0.iter().zip(["info", "warning"]) {
            let start = format!("event=admin_action severity={severity} ");
            assert!(line.starts_with(&start), "{line}");
        }
        Ok(())
    }

    #[test]
    fn the_commands_of_the_clients_are_counted_by_their_result() -> Result<(), RuntimeError> {
        let results = [
            (ResultClass::Ok, 1),
            (ResultClass::Closed, 2),
            (ResultClass::Rejected, 4),
            (ResultClass::Busy, 8),
            (ResultClass::Error, 16),
        ];
        let (observer, _writer) = observer();
        for (result, times) in results {
            for _ in 0..times {
                observer.command_handled(result);
            }
        }
        for (name, expected) in [
            ("client_commands_60s", 31),
            ("client_commands_rejected_60s", 4),
            ("client_commands_busy_60s", 8),
            ("client_commands_failed_60s", 16),
        ] {
            assert_eq!(shown_rate(&observer, name)?, expected, "{name}");
        }
        Ok(())
    }

    /// What everything that is counted is called in `STATS RATES`.
    #[test]
    fn everything_that_happens_counts_under_its_name() -> Result<(), RuntimeError> {
        type Happens = fn(&RuntimeObserver);
        let connection = |purpose| AdmittedConnection {
            generation: crate::connection::ConnectionGeneration::new(1),
            purpose,
            source: crate::state_core::inbox::SourceAddressKey::ipv4([127, 0, 0, 1]),
        };
        let (observer, _writer) = observer();
        let cases: [(&str, Happens); 5] = [
            ("accepts_failed_60s", |observer| observer.accept_failed()),
            ("authentication_started_60s", RuntimeObserver::login_started),
            (
                "authentication_rejected_60s",
                RuntimeObserver::login_rejected,
            ),
            ("operator_commands_rejected_60s", |observer| {
                observer.admin_action(false);
            }),
            ("connections_rejected_60s", |observer| {
                observer.refused(ListenerPurpose::ClientTls, RefusalReason::Admission);
                // Somebody who is no client does not count.
                observer.refused(ListenerPurpose::Federation, RefusalReason::Admission);
            }),
        ];
        for (index, (name, happens)) in cases.iter().enumerate() {
            happens(&observer);
            for (other, (shown, _)) in cases.iter().enumerate() {
                let expected = u64::from(other <= index);
                assert_eq!(
                    shown_rate(&observer, shown)?,
                    expected,
                    "{shown} after {name}"
                );
            }
        }
        observer.admitted(&connection(ListenerPurpose::ClientWss));
        observer.admitted(&connection(ListenerPurpose::Federation));
        observer.admin_admitted(ListenerPurpose::AdminLocal);
        assert_eq!(shown_rate(&observer, "connections_admitted_60s")?, 1);
        Ok(())
    }

    /// What `STATS RATES` shows under this name.
    fn shown_rate(observer: &RuntimeObserver, name: &str) -> Result<u64, RuntimeError> {
        let names = StatsSelector::Rates.fields().iter();
        let mut shown = names.zip(observer.figures().1);
        let found = shown.find(|(shown, _)| **shown == name);
        Ok(found.ok_or(RuntimeError::InvalidValue)?.1)
    }

    #[tokio::test]
    async fn lifecycle_events_use_only_closed_codes_and_purpose() {
        let (observer, writer) = observer();
        observer.storage_recovered();
        observer.storage_indeterminate();
        observer.state_core_ready();
        observer.clock_trust_changed(false);
        observer.clock_trust_changed(true);
        observer.listener_opened(ListenerPurpose::ClientTls);
        observer.listener_closed(ListenerPurpose::ClientTls);
        drop(observer);
        let (target, failures) = writer.run().await;
        assert_eq!(failures, 0);
        let rendered = target.0.join("\n");
        assert!(rendered.contains("event=storage_recovered"));
        assert!(rendered.contains("event=storage_indeterminate"));
        assert!(rendered.contains("event=state_core_ready"));
        assert!(rendered.contains("event=clock_distrusted"));
        assert!(rendered.contains("event=clock_trusted"));
        assert!(rendered.contains("event=listener_opened"));
        assert!(rendered.contains("event=listener_closed"));
        assert!(rendered.contains("purpose=client_tls"));
    }

    #[test]
    fn a_handshake_counts_until_it_has_finished() {
        let (observer, _writer) = observer();
        let handshakes = || observer.figures().0[2];
        observer.tls_started();
        observer.tls_started();
        assert_eq!(handshakes(), 2);
        observer.tls_finished();
        observer.tls_finished();
        assert_eq!(handshakes(), 0);
    }
}
