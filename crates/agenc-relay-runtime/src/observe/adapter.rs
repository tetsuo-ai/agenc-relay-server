//! What the parts of the relay tell its log and its figures.

use std::io;

use agenc_relay_config::SchemaKey;
use agenc_relay_storage::StorageError;
use agenc_relay_transport::TlsHandshakeError;
use agenc_relay_types::{MonotonicClock as _, ServerId, WallClock as _};
use rustix::io::Errno;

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
use crate::observe::log::LogHandle;
use crate::observe::metrics::{Metrics, ResultClass, STATS_RATE_FIELDS, StatsRateField};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::CloseReason;
use crate::supervisor::ShutdownPhase;
use crate::sync::Arc;

/// Writes to the log and counts for `STATS`: no messages, no names and no addresses.
pub struct RuntimeObserver {
    server_id: ServerId,
    wall: SystemWallClock,
    monotonic: SystemMonotonicClock,
    correlation: Arc<CorrelationSource>,
    log: LogHandle,
    metrics: Arc<Metrics>,
}

impl RuntimeObserver {
    /// Creates the observer of a relay. A crash takes its number from the same `correlation`.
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

    /// Records that the relay starts.
    pub fn process_started(&self) {
        self.emit(
            LogEventCode::ProcessStarted,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records that the database is open and in order.
    pub fn storage_recovered(&self) {
        self.emit(
            LogEventCode::StorageRecovered,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records that nobody knows whether the last batch is stored. The relay stops.
    pub fn storage_indeterminate(&self) {
        self.emit(
            LogEventCode::StorageIndeterminate,
            Severity::Critical,
            None,
            None,
            None,
        );
    }

    /// Records that the relay is ready to work.
    pub fn state_core_ready(&self) {
        self.emit(
            LogEventCode::StateCoreReady,
            Severity::Info,
            None,
            None,
            None,
        );
    }

    /// Records that a listener has opened or closed.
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

    /// Records that the clock is right again, or else that it no longer is.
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

    /// Records that the system does not let the relay lock its memory.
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

    /// Counts a batch that the storage has stored.
    pub fn batch_stored(&self) {
        self.record(StatsRateField::BatchesStored);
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

    /// Changes for how many hours a log file is kept.
    pub fn set_log_retention(&self, hours: u64) {
        self.log.set_retention(hours);
    }

    /// Lets the log do what it otherwise does with the next line, because nothing may happen for
    /// days.
    pub fn minute_is_over(&self) {
        if let Ok(now) = self.wall.utc_now() {
            self.log.tell_time(now);
        }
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

    /// Records that the check of a request for encrypted conversations has panicked.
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

    /// Records whether the login of an operator was right.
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

    /// Records that the memory is fuller or emptier than before.
    pub fn overload_transition(&self, class: OverloadClass) {
        let code = LogEventCode::OverloadClassChanged;
        self.emit_event(code, Severity::Warning, |event| event.with_class(class));
    }

    /// Records that a phase of the shutdown begins.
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
        // If the relay has chosen the end, it is a warning.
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
            | CloseReason::Overload
            | CloseReason::NetworkReset => Severity::Warning,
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
        RefusalReason::TlsHandshake(_) | RefusalReason::TlsTimeout => (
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
    use crate::connection::ConnectionGeneration;
    use crate::state_core::inbox::SourceAddressKey;
    use crate::test_support::{TestResult, observer};

    fn connection(purpose: ListenerPurpose) -> AdmittedConnection {
        AdmittedConnection {
            generation: ConnectionGeneration::new(1),
            purpose,
            source: SourceAddressKey::ipv4([127, 0, 0, 1]),
        }
    }

    #[tokio::test]
    async fn a_connection_is_logged_without_its_address() {
        let (observer, observed) = observer();
        observer.admitted(&connection(ListenerPurpose::ClientTls));
        observer.admin_admitted(ListenerPurpose::AdminLocal);
        drop(observer);
        let log = observed.log().await;
        assert_eq!(log.len(), 2);
        for line in log {
            assert!(line.starts_with("event=connection_admitted "), "{line}");
            assert!(!line.contains("127.0.0.1"), "{line}");
        }
    }

    #[tokio::test]
    async fn the_log_says_why_a_connection_has_ended_unless_the_client_has_quit() {
        let ends = [
            (CloseReason::SessionEnded, "info", ""),
            (
                CloseReason::EndedByOperator,
                "info",
                " error=ended_by_operator",
            ),
            (CloseReason::Refused, "warning", " error=admission_refused"),
            (CloseReason::TransportLoss, "info", " error=transport_loss"),
            (
                CloseReason::ProtocolError,
                "warning",
                " error=protocol_error",
            ),
            (CloseReason::SlowConsumer, "warning", " error=slow_consumer"),
            (CloseReason::ReadStall, "warning", " error=read_stall"),
            (CloseReason::WriteStall, "warning", " error=write_stall"),
            (CloseReason::Deadline, "warning", " error=deadline"),
            (CloseReason::Overload, "warning", " error=memory_exhausted"),
            (CloseReason::NetworkReset, "warning", " error=network_reset"),
            (CloseReason::Internal, "error", " error=internal"),
            (CloseReason::Shutdown, "info", " error=cancelled"),
        ];
        let (observer, observed) = observer();
        for (reason, ..) in ends {
            observer.closed(&ConnectionExit {
                generation: ConnectionGeneration::new(1),
                purpose: ListenerPurpose::ClientTls,
                reason,
            });
        }
        drop(observer);
        let log = observed.log().await;
        assert_eq!(log.len(), ends.len());
        for (line, (_, severity, error)) in log.iter().zip(ends) {
            let start = format!("event=connection_closed severity={severity} ");
            let fields = format!(" purpose=client_tls{error} correlation=");
            assert!(line.starts_with(&start), "{line}");
            assert!(line.contains(&fields), "{line}");
        }
    }

    #[tokio::test]
    async fn a_listener_that_cannot_accept_is_counted_each_time_and_logged_with_its_cause()
    -> TestResult {
        let (observer, observed) = observer();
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
        assert_eq!(observed.rate("accepts_failed_60s")?, 6);
        drop(observer);
        let log = observed.log().await;
        assert_eq!(log.len(), causes.len());
        for (line, (_, cause)) in log.iter().zip(causes) {
            let expected = format!(" purpose=client_tls {cause} count=le_10k ");
            assert!(line.starts_with("event=accept_failed severity=error "));
            assert!(line.contains(&expected), "{line}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_command_of_an_operator_counts_and_is_a_warning() -> TestResult {
        let (observer, observed) = observer();
        observer.admin_action(true);
        observer.command_handled(ResultClass::Rejected);
        let name = "operator_commands_rejected_60s";
        assert_eq!(observed.rate(name)?, 0);
        observer.admin_action(false);
        assert_eq!(observed.rate(name)?, 1);
        drop(observer);
        let log = observed.log().await;
        assert_eq!(log.len(), 2);
        for (line, severity) in log.iter().zip(["info", "warning"]) {
            let start = format!("event=admin_action severity={severity} ");
            assert!(line.starts_with(&start), "{line}");
        }
        Ok(())
    }

    #[test]
    fn the_commands_of_the_clients_are_counted_by_their_result() -> TestResult {
        let results = [
            (ResultClass::Ok, 1),
            (ResultClass::Closed, 2),
            (ResultClass::Rejected, 4),
            (ResultClass::Busy, 8),
            (ResultClass::Error, 16),
        ];
        let (observer, observed) = observer();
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
            assert_eq!(observed.rate(name)?, expected, "{name}");
        }
        Ok(())
    }

    /// What everything that is counted is called in `STATS RATES`.
    #[test]
    fn everything_that_happens_counts_under_its_name() -> TestResult {
        type Happens = fn(&RuntimeObserver);
        let (observer, observed) = observer();
        let cases: [(&str, Happens); 6] = [
            ("accepts_failed_60s", |observer| observer.accept_failed()),
            ("batches_stored_60s", RuntimeObserver::batch_stored),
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
                assert_eq!(observed.rate(shown)?, expected, "{shown} after {name}");
            }
        }
        observer.admitted(&connection(ListenerPurpose::ClientWss));
        observer.admitted(&connection(ListenerPurpose::Federation));
        observer.admin_admitted(ListenerPurpose::AdminLocal);
        assert_eq!(observed.rate("connections_admitted_60s")?, 1);
        Ok(())
    }

    #[tokio::test]
    async fn what_happens_to_the_relay_is_logged_under_its_name() {
        let (observer, observed) = observer();
        observer.storage_recovered();
        observer.storage_indeterminate();
        observer.state_core_ready();
        observer.clock_trust_changed(false);
        observer.clock_trust_changed(true);
        observer.listener_opened(ListenerPurpose::ClientTls);
        observer.listener_closed(ListenerPurpose::ClientTls);
        observer.admin_authentication(ListenerPurpose::AdminLocal, true);
        observer.admin_authentication(ListenerPurpose::AdminTls, false);
        drop(observer);
        let log = observed.log().await;
        let expected = [
            ("storage_recovered", "info", ""),
            ("storage_indeterminate", "critical", ""),
            ("state_core_ready", "info", ""),
            ("clock_distrusted", "warning", ""),
            ("clock_trusted", "info", ""),
            ("listener_opened", "info", " purpose=client_tls"),
            ("listener_closed", "info", " purpose=client_tls"),
            ("admin_authenticated", "info", " purpose=admin_local"),
            (
                "admin_rejected",
                "warning",
                " purpose=admin_tls error=authentication_failed",
            ),
        ];
        assert_eq!(log.len(), expected.len());
        for (line, (event, severity, fields)) in log.iter().zip(expected) {
            let start = format!("event={event} severity={severity} ");
            assert!(line.starts_with(&start), "{line}");
            assert!(line.contains(&format!("{fields} correlation=")), "{line}");
        }
    }

    /// `STATS RUNTIME` counts them. Operators and edges have connections too.
    #[test]
    fn only_a_client_counts_as_one_until_it_leaves() {
        let (observer, _observed) = observer();
        let clients = || observer.figures().0[1];
        let leaves = |purpose| {
            observer.closed(&ConnectionExit {
                generation: ConnectionGeneration::new(1),
                purpose,
                reason: CloseReason::SessionEnded,
            });
        };
        observer.admitted(&connection(ListenerPurpose::ClientTls));
        observer.admitted(&connection(ListenerPurpose::Federation));
        observer.admin_admitted(ListenerPurpose::AdminLocal);
        assert_eq!(clients(), 1);
        leaves(ListenerPurpose::Federation);
        leaves(ListenerPurpose::AdminLocal);
        assert_eq!(clients(), 1);
        leaves(ListenerPurpose::ClientTls);
        assert_eq!(clients(), 0);
    }

    #[test]
    fn a_handshake_counts_until_it_has_finished() {
        let (observer, _observed) = observer();
        let handshakes = || observer.figures().0[2];
        observer.tls_started();
        observer.tls_started();
        assert_eq!(handshakes(), 2);
        observer.tls_finished();
        observer.tls_finished();
        assert_eq!(handshakes(), 0);
    }
}
