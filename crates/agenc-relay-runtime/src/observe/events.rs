//! The closed log event registry.
//!
//! A [`LogEvent`] can carry only the allowed common fields: event code,
//! severity, coarse UTC second, server ID, software version, listener
//! purpose, typed public error code, bounded duration bucket, bounded
//! count bucket, how full the memory pool is, a reason, the name of a setting,
//! and a process-local correlation number. Every field is a closed enum, a
//! bounded number, or the server's own public identity, so no address, login,
//! nickname, channel name, body, or raw input can be logged by construction.
//! The type deliberately implements no `Debug`.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};

use agenc_relay_config::SchemaKey;
use agenc_relay_crypto::{CryptoError, OsEntropy};
use agenc_relay_storage::{FilesystemCause, StorageError};
use agenc_relay_types::{ServerId, UtcSecond};

use crate::admission::OverloadClass;
use crate::federation::LinkCloseReason;
use crate::federation::owner::LinkSetupFailure;
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::CloseReason;

/// The software version recorded on every event.
pub const SOFTWARE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Closed registry of loggable events.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogEventCode {
    /// The process started and read its configuration.
    ProcessStarted,
    /// Storage recovery completed and the seed was accepted.
    StorageRecovered,
    /// The storage owner entered indeterminate state; shutdown follows.
    StorageIndeterminate,
    /// StateCore reconstruction completed; readiness may become true.
    StateCoreReady,
    /// A listener opened.
    ListenerOpened,
    /// A listener closed.
    ListenerClosed,
    /// The operating system did not give a listener its next connections; the count bucket
    /// carries how often since the last line of this listener.
    AcceptFailed,
    /// A connection was admitted after both permits were acquired.
    ConnectionAdmitted,
    /// A connection was refused before any task was spawned.
    ConnectionRefused,
    /// A connection closed.
    ConnectionClosed,
    /// A TLS handshake failed or timed out.
    TlsHandshakeFailed,
    /// The negotiated ALPN did not match the listener purpose.
    AlpnRejected,
    /// The memory overload class changed.
    OverloadClassChanged,
    /// The memory budget refused a permit batch.
    MemoryExhausted,
    /// A batch is stored; the count bucket carries by how many bytes the database has grown.
    StorageBatch,
    /// The storage takes no changes; the count bucket carries how many it has refused since the
    /// last line.
    StorageRefused,
    /// The storage takes changes again.
    StorageResumed,
    /// The storage cannot read something; the count bucket carries how often since the last line.
    StorageReadFailed,
    /// The storage refused an integrity checkpoint. It tries again after some more batches.
    IntegrityCheckpointRefused,
    /// The storage refused a checkpoint of the audit log, so the events that are too old stay.
    AuditCheckpointRefused,
    /// An administrative session authenticated.
    AdminAuthenticated,
    /// An administrative proof failed and the connection closed.
    AdminRejected,
    /// A reload was applied at one state revision.
    ReloadApplied,
    /// A reload candidate was rejected; the prior configuration stays.
    ReloadRejected,
    /// One authenticated administrative command completed or was rejected.
    AdminAction,
    /// An account or authentication request was refused; the reason field names the check.
    AccountRequestRefused,
    /// The shutdown quiesce phase began.
    ShutdownQuiesce,
    /// The shutdown drain phase began.
    ShutdownDrain,
    /// The shutdown flush phase began.
    ShutdownFlush,
    /// The shutdown stop phase began.
    ShutdownStop,
    /// A host hardening control was absent or a lock failed.
    HardeningWarning,
    /// Wall time diverged from monotonic time for five minutes.
    ClockDistrusted,
    /// Wall time was trusted again after ten continuous minutes.
    ClockTrusted,
    /// This relay and another one work together.
    FederationLinkEstablished,
    /// A link to another relay has ended; the reason field says why.
    FederationLinkClosed,
    /// This relay and another one have not come to work together; the reason field says why.
    FederationLinkFailed,
    /// Rows of encrypted conversations cannot be read; the count bucket
    /// carries how many. The conversations go on without them.
    ConversationRowsDamaged,
    /// A request for encrypted conversations was refused because the check
    /// of it panicked.
    ConversationCheckFailed,
    /// A task panicked; the process terminates after this event.
    Crash,
    /// Events were dropped because the log queue was full; the count bucket
    /// carries how many.
    LogDropped,
}

impl LogEventCode {
    /// Every registered code.
    pub const ALL: [Self; 40] = [
        Self::ProcessStarted,
        Self::StorageRecovered,
        Self::StorageIndeterminate,
        Self::StateCoreReady,
        Self::ListenerOpened,
        Self::ListenerClosed,
        Self::AcceptFailed,
        Self::ConnectionAdmitted,
        Self::ConnectionRefused,
        Self::ConnectionClosed,
        Self::TlsHandshakeFailed,
        Self::AlpnRejected,
        Self::OverloadClassChanged,
        Self::MemoryExhausted,
        Self::StorageBatch,
        Self::StorageRefused,
        Self::StorageResumed,
        Self::StorageReadFailed,
        Self::IntegrityCheckpointRefused,
        Self::AuditCheckpointRefused,
        Self::AdminAuthenticated,
        Self::AdminRejected,
        Self::ReloadApplied,
        Self::ReloadRejected,
        Self::AdminAction,
        Self::AccountRequestRefused,
        Self::ShutdownQuiesce,
        Self::ShutdownDrain,
        Self::ShutdownFlush,
        Self::ShutdownStop,
        Self::HardeningWarning,
        Self::ClockDistrusted,
        Self::ClockTrusted,
        Self::FederationLinkEstablished,
        Self::FederationLinkClosed,
        Self::FederationLinkFailed,
        Self::ConversationRowsDamaged,
        Self::ConversationCheckFailed,
        Self::Crash,
        Self::LogDropped,
    ];

    /// Returns the fixed wire label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ProcessStarted => "process_started",
            Self::StorageRecovered => "storage_recovered",
            Self::StorageIndeterminate => "storage_indeterminate",
            Self::StateCoreReady => "state_core_ready",
            Self::ListenerOpened => "listener_opened",
            Self::ListenerClosed => "listener_closed",
            Self::AcceptFailed => "accept_failed",
            Self::ConnectionAdmitted => "connection_admitted",
            Self::ConnectionRefused => "connection_refused",
            Self::ConnectionClosed => "connection_closed",
            Self::TlsHandshakeFailed => "tls_handshake_failed",
            Self::AlpnRejected => "alpn_rejected",
            Self::OverloadClassChanged => "overload_class_changed",
            Self::MemoryExhausted => "memory_exhausted",
            Self::StorageBatch => "storage_batch",
            Self::StorageRefused => "storage_refused",
            Self::StorageResumed => "storage_resumed",
            Self::StorageReadFailed => "storage_read_failed",
            Self::IntegrityCheckpointRefused => "integrity_checkpoint_refused",
            Self::AuditCheckpointRefused => "audit_checkpoint_refused",
            Self::AdminAuthenticated => "admin_authenticated",
            Self::AdminRejected => "admin_rejected",
            Self::ReloadApplied => "reload_applied",
            Self::ReloadRejected => "reload_rejected",
            Self::AdminAction => "admin_action",
            Self::AccountRequestRefused => "account_request_refused",
            Self::ShutdownQuiesce => "shutdown_quiesce",
            Self::ShutdownDrain => "shutdown_drain",
            Self::ShutdownFlush => "shutdown_flush",
            Self::ShutdownStop => "shutdown_stop",
            Self::HardeningWarning => "hardening_warning",
            Self::ClockDistrusted => "clock_distrusted",
            Self::ClockTrusted => "clock_trusted",
            Self::FederationLinkEstablished => "federation_link_established",
            Self::FederationLinkClosed => "federation_link_closed",
            Self::FederationLinkFailed => "federation_link_failed",
            Self::ConversationRowsDamaged => "conversation_rows_damaged",
            Self::ConversationCheckFailed => "conversation_check_failed",
            Self::Crash => "crash",
            Self::LogDropped => "log_dropped",
        }
    }
}

/// Closed severities.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Severity {
    /// Operational detail; never enabled on a public listener at runtime.
    Debug,
    /// Normal operation.
    Info,
    /// Degraded but serving.
    Warning,
    /// A request or connection failed.
    Error,
    /// The process is stopping or unsafe to continue.
    Critical,
}

impl Severity {
    /// Returns the fixed wire label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }
}

/// Closed public error codes; never error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicErrorCode {
    /// The storage owner is unavailable or closed.
    StorageUnavailable,
    /// Stored rows cannot be read, or are not those that the storage has counted.
    StorageDamaged,
    /// The memory budget refused a batch.
    MemoryExhausted,
    /// A bounded ceiling was reached.
    LimitExceeded,
    /// A runtime invariant or arithmetic check failed.
    Internal,
    /// TLS negotiation failed.
    TlsFailure,
    /// ALPN did not match.
    AlpnMismatch,
    /// The relay did not admit the peer, or does so no longer.
    AdmissionRefused,
    /// An authentication proof failed.
    AuthenticationFailed,
    /// The operation was cancelled by its owner.
    Cancelled,
    /// The storage filesystem adapter refused an operation for this closed cause.
    FilesystemRejected(FilesystemCause),
    /// An operator ended the session or suspended its account.
    EndedByOperator,
    /// The transport ended without a protocol close.
    TransportLoss,
    /// The other side sent a malformed line, or more than it may.
    ProtocolError,
    /// The output queue reached its hard limit.
    SlowConsumer,
    /// The reader stayed paused past the inbox stall budget.
    ReadStall,
    /// A write stalled past its grace period.
    WriteStall,
    /// A registration, handshake, open-acknowledgement, or keepalive
    /// deadline expired.
    Deadline,
}

impl PublicErrorCode {
    /// Maps a refusal of the storage to its public code.
    #[must_use]
    pub const fn from_storage(error: StorageError) -> Self {
        match error {
            StorageError::LimitExceeded => Self::LimitExceeded,
            StorageError::FilesystemRejected(cause) => Self::FilesystemRejected(cause),
            StorageError::InvalidEncoding
            | StorageError::UnsupportedVersion
            | StorageError::AuthenticationFailed
            | StorageError::StaleState => Self::StorageDamaged,
            StorageError::Overflow
            | StorageError::AllocationFailed
            | StorageError::QueueFull
            | StorageError::Unavailable
            | StorageError::WriterLocked
            | StorageError::DatabaseNotClosed
            | StorageError::DatabaseRejected
            | StorageError::ResumeMismatch
            | StorageError::AllowanceRefused(_)
            | StorageError::UnboundedRegion(_) => Self::StorageUnavailable,
        }
    }

    /// Maps a connection close to the closed label a `connection_closed`
    /// event carries, so a close after admission is attributable from the
    /// log alone; an orderly client quit carries none.
    #[must_use]
    pub const fn from_close(reason: CloseReason) -> Option<Self> {
        match reason {
            CloseReason::SessionEnded => None,
            CloseReason::EndedByOperator => Some(Self::EndedByOperator),
            CloseReason::Refused => Some(Self::AdmissionRefused),
            CloseReason::TransportLoss => Some(Self::TransportLoss),
            CloseReason::ProtocolError => Some(Self::ProtocolError),
            CloseReason::SlowConsumer => Some(Self::SlowConsumer),
            CloseReason::ReadStall => Some(Self::ReadStall),
            CloseReason::WriteStall => Some(Self::WriteStall),
            CloseReason::Deadline => Some(Self::Deadline),
            CloseReason::Overload => Some(Self::MemoryExhausted),
            CloseReason::Internal => Some(Self::Internal),
            CloseReason::Shutdown => Some(Self::Cancelled),
        }
    }

    /// Returns the fixed wire label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StorageUnavailable => "storage_unavailable",
            Self::StorageDamaged => "storage_damaged",
            Self::MemoryExhausted => "memory_exhausted",
            Self::LimitExceeded => "limit_exceeded",
            Self::Internal => "internal",
            Self::TlsFailure => "tls_failure",
            Self::AlpnMismatch => "alpn_mismatch",
            Self::AdmissionRefused => "admission_refused",
            Self::AuthenticationFailed => "authentication_failed",
            Self::Cancelled => "cancelled",
            Self::FilesystemRejected(FilesystemCause::MissingState) => "filesystem_missing_state",
            Self::FilesystemRejected(FilesystemCause::PermissionRejected) => {
                "filesystem_permission_rejected"
            }
            Self::FilesystemRejected(FilesystemCause::InsufficientCapacity) => {
                "filesystem_insufficient_capacity"
            }
            Self::FilesystemRejected(FilesystemCause::Unsupported) => "filesystem_unsupported",
            Self::FilesystemRejected(FilesystemCause::IoFailure) => "filesystem_io_failure",
            Self::FilesystemRejected(FilesystemCause::UnsafePath) => "filesystem_unsafe_path",
            Self::FilesystemRejected(FilesystemCause::Unknown) => "filesystem_unknown",
            Self::EndedByOperator => "ended_by_operator",
            Self::TransportLoss => "transport_loss",
            Self::ProtocolError => "protocol_error",
            Self::SlowConsumer => "slow_consumer",
            Self::ReadStall => "read_stall",
            Self::WriteStall => "write_stall",
            Self::Deadline => "deadline",
        }
    }
}

/// Fixed byte and count buckets.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CountBucket {
    /// At most one.
    UpTo1,
    /// At most ten.
    UpTo10,
    /// At most one hundred.
    UpTo100,
    /// At most one thousand.
    UpTo1K,
    /// At most ten thousand.
    UpTo10K,
    /// At most one hundred thousand.
    UpTo100K,
    /// More than one hundred thousand.
    Over100K,
}

impl CountBucket {
    /// Buckets a count or byte total.
    #[must_use]
    pub const fn from_count(count: u64) -> Self {
        match count {
            0..=1 => Self::UpTo1,
            2..=10 => Self::UpTo10,
            11..=100 => Self::UpTo100,
            101..=1_000 => Self::UpTo1K,
            1_001..=10_000 => Self::UpTo10K,
            10_001..=100_000 => Self::UpTo100K,
            _ => Self::Over100K,
        }
    }

    /// Returns the fixed wire label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::UpTo1 => "le_1",
            Self::UpTo10 => "le_10",
            Self::UpTo100 => "le_100",
            Self::UpTo1K => "le_1k",
            Self::UpTo10K => "le_10k",
            Self::UpTo100K => "le_100k",
            Self::Over100K => "gt_100k",
        }
    }
}

/// A fresh process-local correlation number; never a protocol identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorrelationNumber(u64);

impl CorrelationNumber {
    /// Returns the primitive number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Random process base plus a counter.
pub struct CorrelationSource {
    base: u64,
    counter: AtomicU64,
}

impl CorrelationSource {
    /// Starts the sequence at an explicit base.
    #[must_use]
    pub const fn new(base: u64) -> Self {
        Self {
            base,
            counter: AtomicU64::new(0),
        }
    }

    /// Draws the base from the operating-system entropy authority.
    pub fn from_os_entropy() -> Result<Self, CryptoError> {
        let mut bytes = [0_u8; 8];
        OsEntropy::fill(&mut bytes)?;
        Ok(Self::new(u64::from_be_bytes(bytes)))
    }

    /// Issues the next number; the sum wraps deliberately because only
    /// process-local distinctness matters, never magnitude.
    pub fn next(&self) -> CorrelationNumber {
        let offset = self.counter.fetch_add(1, Ordering::Relaxed);
        CorrelationNumber(self.base.wrapping_add(offset))
    }
}

/// Why an account or authentication request was refused. The set is closed and names the
/// check that refused, never a login, an account, a session or a connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountRefusalReason {
    /// The request could not be opened or read.
    RequestUnreadable,
    /// The second message came too late, or without a first one.
    NoLiveExchange,
    /// Too many attempts.
    RateLimit,
    /// The password or the key of the device is wrong, or the account is unknown or suspended.
    Unproven,
    /// The policy, the invitation or the login name does not allow the new account.
    NotCreated,
    /// The account cannot be deleted while it is the only owner of a channel.
    OwnsChannel,
    /// The account service had no worker, storage or clock for the request.
    Unavailable,
}

impl AccountRefusalReason {
    /// The stable log label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::RequestUnreadable => "request_unreadable",
            Self::NoLiveExchange => "no_live_exchange",
            Self::RateLimit => "rate_limit",
            Self::Unproven => "unproven",
            Self::NotCreated => "not_created",
            Self::OwnsChannel => "owns_channel",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Why a changed configuration does not come into effect. The one before it stays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReloadRefusalReason {
    /// The file, or one that it names, has a mistake.
    InvalidConfig,
    /// Something has changed that needs a restart.
    RestartRequired,
    /// A value in `[limits]` is higher than before, which only an operator can do.
    LimitRaised,
    /// A limit is below what is in use.
    BelowUse,
    /// Another reload is under way, or the relay stops.
    Busy,
    /// The change cannot be stored.
    StorageUnavailable,
}

impl ReloadRefusalReason {
    /// The stable log label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid_config",
            Self::RestartRequired => "restart_required",
            Self::LimitRaised => "limit_raised",
            Self::BelowUse => "below_use",
            Self::Busy => "busy",
            Self::StorageUnavailable => "storage_unavailable",
        }
    }
}

/// What a line says besides when it happened and how much: the event, the listener, the error and
/// the reason.
pub(crate) type LogSubject = (
    LogEventCode,
    Option<ListenerPurpose>,
    Option<PublicErrorCode>,
    Option<&'static str>,
);

/// One structured log line holding only the allowed common fields.
pub struct LogEvent {
    code: LogEventCode,
    severity: Severity,
    utc_second: UtcSecond,
    server_id: ServerId,
    listener_purpose: Option<ListenerPurpose>,
    error_code: Option<PublicErrorCode>,
    count: Option<CountBucket>,
    class: Option<OverloadClass>,
    /// A word of one of the closed sets that the setters take.
    reason: Option<&'static str>,
    /// The name of a setting, never its value.
    setting: Option<SchemaKey>,
    correlation: CorrelationNumber,
}

impl LogEvent {
    /// Creates an event with the mandatory fields only.
    #[must_use]
    pub const fn new(
        code: LogEventCode,
        severity: Severity,
        utc_second: UtcSecond,
        server_id: ServerId,
        correlation: CorrelationNumber,
    ) -> Self {
        Self {
            code,
            severity,
            utc_second,
            server_id,
            listener_purpose: None,
            error_code: None,
            count: None,
            class: None,
            reason: None,
            setting: None,
            correlation,
        }
    }

    /// Attaches the check that refused an account request.
    #[must_use]
    pub const fn with_refusal(mut self, reason: AccountRefusalReason) -> Self {
        self.reason = Some(reason.label());
        self
    }

    /// Attaches why a changed configuration was refused, and the first setting that is to blame.
    #[must_use]
    pub const fn with_reload_refusal(
        mut self,
        reason: ReloadRefusalReason,
        setting: Option<SchemaKey>,
    ) -> Self {
        self.reason = Some(reason.label());
        self.setting = setting;
        self
    }

    /// Attaches why a link has ended.
    #[must_use]
    pub const fn with_link_end(mut self, reason: LinkCloseReason) -> Self {
        self.reason = Some(reason.label());
        self
    }

    /// Attaches why a link has not come about.
    #[must_use]
    pub const fn with_link_failure(mut self, failure: LinkSetupFailure) -> Self {
        self.reason = Some(failure.label());
        self
    }

    /// Attaches the listener purpose.
    #[must_use]
    pub const fn with_purpose(mut self, purpose: ListenerPurpose) -> Self {
        self.listener_purpose = Some(purpose);
        self
    }

    /// Attaches a typed public error code.
    #[must_use]
    pub const fn with_error(mut self, error: PublicErrorCode) -> Self {
        self.error_code = Some(error);
        self
    }

    /// Attaches a bounded count bucket.
    #[must_use]
    pub const fn with_count(mut self, count: CountBucket) -> Self {
        self.count = Some(count);
        self
    }

    /// Attaches how full the memory pool is.
    #[must_use]
    pub const fn with_class(mut self, class: OverloadClass) -> Self {
        self.class = Some(class);
        self
    }

    /// Returns the event code.
    #[must_use]
    pub const fn code(&self) -> LogEventCode {
        self.code
    }

    /// Returns the severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// Returns the coarse UTC second the event was stamped with.
    #[must_use]
    pub const fn utc_second(&self) -> UtcSecond {
        self.utc_second
    }

    /// Returns the listener purpose, if attached.
    #[must_use]
    pub const fn purpose(&self) -> Option<ListenerPurpose> {
        self.listener_purpose
    }

    /// Returns what the line says.
    pub(crate) const fn subject(&self) -> LogSubject {
        (
            self.code,
            self.listener_purpose,
            self.error_code,
            self.reason,
        )
    }
}

impl fmt::Display for LogEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "event={} severity={} utc={} server={} version={}",
            self.code.label(),
            self.severity.label(),
            self.utc_second.get(),
            self.server_id.to_base64url(),
            SOFTWARE_VERSION,
        )?;
        if let Some(purpose) = self.listener_purpose {
            write!(formatter, " purpose={}", purpose.as_str())?;
        }
        if let Some(error) = self.error_code {
            write!(formatter, " error={}", error.label())?;
        }
        if let Some(count) = self.count {
            write!(formatter, " count={}", count.label())?;
        }
        if let Some(class) = self.class {
            write!(formatter, " class={}", class.label())?;
        }
        if let Some(reason) = self.reason {
            write!(formatter, " reason={reason}")?;
        }
        if let Some(setting) = self.setting {
            write!(formatter, " setting={setting}")?;
        }
        write!(formatter, " correlation={}", self.correlation.get())
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn a_refused_account_request_names_its_check_and_nothing_else() {
        let labels = [
            (
                AccountRefusalReason::RequestUnreadable,
                "request_unreadable",
            ),
            (AccountRefusalReason::NoLiveExchange, "no_live_exchange"),
            (AccountRefusalReason::RateLimit, "rate_limit"),
            (AccountRefusalReason::Unproven, "unproven"),
            (AccountRefusalReason::NotCreated, "not_created"),
            (AccountRefusalReason::OwnsChannel, "owns_channel"),
            (AccountRefusalReason::Unavailable, "unavailable"),
        ];
        for (reason, label) in labels {
            assert_eq!(reason.label(), label);
            let line = LogEvent::new(
                LogEventCode::AccountRequestRefused,
                Severity::Warning,
                UtcSecond::from_unix_seconds(1_767_225_600),
                ServerId::from_bytes([3; 16]),
                CorrelationSource::new(0).next(),
            )
            .with_refusal(reason)
            .to_string();
            assert!(
                line.starts_with("event=account_request_refused severity=warning utc=1767225600 ")
            );
            assert!(line.contains(&format!(" reason={label} correlation=")));
            assert!(!line.contains("purpose=") && !line.contains("error="));
        }
    }

    const FORBIDDEN: [&str; 21] = [
        "198.51.100.77",
        "user-port-49152",
        "clientexampleonion.onion",
        "login-canary-value",
        "keyed-login-digest-canary",
        "password-canary-value",
        "access-token-canary-value",
        "channel-key-canary-value",
        "CN=certificate-subject-canary",
        "account-id-canary-value",
        "opaque-credential-canary",
        "user-id-canary-value",
        "nickname-canary-value",
        "#channel-canary-value",
        "message-body-canary-value",
        "tag-body-canary-value",
        "database-key-canary-value",
        "database-value-canary-value",
        "secret-canary-value",
        "moderation-reason-canary",
        "raw-parser-input-canary",
    ];

    fn server_id() -> ServerId {
        ServerId::from_bytes([7; 16])
    }

    #[test]
    fn every_code_renders_only_the_allowed_fixed_vocabulary() {
        let source = CorrelationSource::new(0);
        for code in LogEventCode::ALL {
            let event = LogEvent::new(
                code,
                Severity::Warning,
                UtcSecond::from_unix_seconds(1_767_225_600),
                server_id(),
                source.next(),
            )
            .with_purpose(ListenerPurpose::ClientOnion)
            .with_error(PublicErrorCode::TlsFailure)
            .with_count(CountBucket::UpTo10K)
            .with_reload_refusal(
                ReloadRefusalReason::RestartRequired,
                Some(SchemaKey::indexed("listeners.endpoint", 1, "bind")),
            );
            let text = event.to_string();
            assert_eq!(event.code(), code);
            assert_eq!(event.severity(), Severity::Warning);
            for forbidden in FORBIDDEN {
                assert!(!text.contains(forbidden), "{text}");
            }
            assert!(
                text.bytes().all(|byte| byte.is_ascii_alphanumeric()
                    || matches!(byte, b'=' | b' ' | b'_' | b'-' | b'.' | b'[' | b']')),
                "{text}"
            );
            assert!(text.starts_with(&format!(
                "event={} severity=warning utc=1767225600 server=",
                code.label()
            )));
            assert!(text.contains(
                " purpose=client_onion error=tls_failure count=le_10k \
                 reason=restart_required setting=listeners.endpoint[1].bind correlation="
            ));
        }
        let minimal = LogEvent::new(
            LogEventCode::Crash,
            Severity::Critical,
            UtcSecond::from_unix_seconds(0),
            server_id(),
            source.next(),
        )
        .to_string();
        assert!(!minimal.contains("purpose="));
        assert!(!minimal.contains("error="));
        assert!(minimal.ends_with(&format!(" correlation={}", LogEventCode::ALL.len())));
    }

    #[test]
    fn buckets_split_at_their_exact_boundaries() {
        let counts = [
            (0, CountBucket::UpTo1),
            (1, CountBucket::UpTo1),
            (2, CountBucket::UpTo10),
            (10, CountBucket::UpTo10),
            (11, CountBucket::UpTo100),
            (100, CountBucket::UpTo100),
            (101, CountBucket::UpTo1K),
            (1_000, CountBucket::UpTo1K),
            (1_001, CountBucket::UpTo10K),
            (10_000, CountBucket::UpTo10K),
            (10_001, CountBucket::UpTo100K),
            (100_000, CountBucket::UpTo100K),
            (100_001, CountBucket::Over100K),
        ];
        for (count, expected) in counts {
            assert_eq!(CountBucket::from_count(count), expected, "{count}");
            assert!(!expected.label().is_empty());
        }
    }

    #[test]
    fn public_error_codes_name_what_the_storage_refuses_and_severities_order() {
        for (error, label) in [
            (StorageError::Unavailable, "storage_unavailable"),
            (StorageError::LimitExceeded, "limit_exceeded"),
            (StorageError::StaleState, "storage_damaged"),
        ] {
            assert_eq!(PublicErrorCode::from_storage(error).label(), label);
        }
        for cause in FilesystemCause::ALL {
            let error = StorageError::FilesystemRejected(cause);
            let label = PublicErrorCode::from_storage(error).label();
            assert_eq!(label, format!("filesystem_{}", cause.label()));
        }
        for code in [
            PublicErrorCode::StorageDamaged,
            PublicErrorCode::TlsFailure,
            PublicErrorCode::AlpnMismatch,
            PublicErrorCode::AdmissionRefused,
            PublicErrorCode::AuthenticationFailed,
            PublicErrorCode::TransportLoss,
            PublicErrorCode::ProtocolError,
            PublicErrorCode::SlowConsumer,
            PublicErrorCode::ReadStall,
            PublicErrorCode::WriteStall,
            PublicErrorCode::Deadline,
        ] {
            assert!(code.label().is_ascii());
            assert!(
                code.label()
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            );
        }
        assert!(Severity::Debug < Severity::Info);
        assert!(Severity::Error < Severity::Critical);
        assert_eq!(Severity::Info.label(), "info");
    }

    #[test]
    fn every_close_reason_maps_to_one_closed_label_except_an_orderly_quit() {
        let mapping = [
            (CloseReason::SessionEnded, None),
            (
                CloseReason::EndedByOperator,
                Some(PublicErrorCode::EndedByOperator),
            ),
            (
                CloseReason::Refused,
                Some(PublicErrorCode::AdmissionRefused),
            ),
            (
                CloseReason::TransportLoss,
                Some(PublicErrorCode::TransportLoss),
            ),
            (
                CloseReason::ProtocolError,
                Some(PublicErrorCode::ProtocolError),
            ),
            (
                CloseReason::SlowConsumer,
                Some(PublicErrorCode::SlowConsumer),
            ),
            (CloseReason::ReadStall, Some(PublicErrorCode::ReadStall)),
            (CloseReason::WriteStall, Some(PublicErrorCode::WriteStall)),
            (CloseReason::Deadline, Some(PublicErrorCode::Deadline)),
            (
                CloseReason::Overload,
                Some(PublicErrorCode::MemoryExhausted),
            ),
            (CloseReason::Internal, Some(PublicErrorCode::Internal)),
            (CloseReason::Shutdown, Some(PublicErrorCode::Cancelled)),
        ];
        for (reason, expected) in mapping {
            assert_eq!(PublicErrorCode::from_close(reason), expected, "{reason:?}");
        }
        let labels = mapping
            .iter()
            .filter_map(|(_, code)| code.map(PublicErrorCode::label))
            .collect::<Vec<_>>();
        let mut distinct = labels.clone();
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), labels.len(), "close labels are distinct");
    }

    #[test]
    fn correlation_numbers_advance_from_the_base_and_wrap_without_panic() -> Result<(), CryptoError>
    {
        let source = CorrelationSource::new(u64::MAX);
        assert_eq!(source.next().get(), u64::MAX);
        assert_eq!(source.next().get(), 0);
        let drawn = CorrelationSource::from_os_entropy()?;
        let first = drawn.next();
        let second = drawn.next();
        assert_eq!(second.get(), first.get().wrapping_add(1));
        Ok(())
    }
}
