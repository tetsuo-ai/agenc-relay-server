//! What the log can say.
//!
//! An event only has fields for fixed words, numbers, the name of a setting and the identifier of
//! this relay. No address, login, nickname, channel name or message can get into the log.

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

/// The version that every line names.
pub const SOFTWARE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What has happened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogEventCode {
    /// The relay starts. It has read its configuration.
    ProcessStarted,
    /// The database is open and in order.
    StorageRecovered,
    /// Nobody knows whether the last batch is stored. The relay stops.
    StorageIndeterminate,
    /// The relay is ready to work.
    StateCoreReady,
    /// A listener opened.
    ListenerOpened,
    /// A listener closed.
    ListenerClosed,
    /// The operating system did not give a listener its next connections; the count says how
    /// often since the last line of this listener.
    AcceptFailed,
    /// The relay has taken a connection.
    ConnectionAdmitted,
    /// The relay did not take a connection.
    ConnectionRefused,
    /// A connection closed.
    ConnectionClosed,
    /// A TLS handshake failed or timed out.
    TlsHandshakeFailed,
    /// The other side wants another protocol, or does not say which one.
    AlpnRejected,
    /// The memory is fuller or emptier than before.
    OverloadClassChanged,
    /// There was no memory for a new connection.
    MemoryExhausted,
    /// The storage takes no changes; the count says how many it has refused since the last line.
    StorageRefused,
    /// The storage takes changes again.
    StorageResumed,
    /// The storage cannot read something; the count says how often since the last line.
    StorageReadFailed,
    /// The storage refused an integrity checkpoint. It tries again after some more batches.
    IntegrityCheckpointRefused,
    /// The storage refused a checkpoint of the audit log, so the events that are too old stay.
    AuditCheckpointRefused,
    /// An operator has logged in.
    AdminAuthenticated,
    /// The login of an operator has failed.
    AdminRejected,
    /// A changed configuration is in effect.
    ReloadApplied,
    /// A changed configuration was refused. The one before it stays.
    ReloadRejected,
    /// A command of an operator was carried out, was refused or has failed.
    AdminAction,
    /// An account or authentication request was refused; the reason field names the check.
    AccountRequestRefused,
    /// The relay begins to stop, and takes nobody any more.
    ShutdownQuiesce,
    /// The relay finishes what it has begun.
    ShutdownDrain,
    /// The last lines go out.
    ShutdownFlush,
    /// What still runs ends, and the database is closed.
    ShutdownStop,
    /// The system does not let the relay lock its memory.
    HardeningWarning,
    /// The clock of the machine has been wrong for five minutes.
    ClockDistrusted,
    /// The clock has been right again for ten minutes.
    ClockTrusted,
    /// This relay and another one work together.
    FederationLinkEstablished,
    /// A link to another relay has ended; the reason field says why.
    FederationLinkClosed,
    /// This relay and another one have not come to work together; the reason field says why.
    FederationLinkFailed,
    /// Rows of encrypted conversations cannot be read; the count says how many. The conversations
    /// go on without them.
    ConversationRowsDamaged,
    /// A request for encrypted conversations was refused because the check of it panicked.
    ConversationCheckFailed,
    /// Something panicked. The process ends.
    Crash,
    /// Events are missing here, because they found no room, could not be written or came too often;
    /// the count says how many.
    LogDropped,
}

impl LogEventCode {
    /// Every event.
    pub const ALL: [Self; 39] = [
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

    /// Returns the word that the log has for it.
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

/// How bad it is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    /// Nothing is wrong.
    Info,
    /// Something did not work, often through the fault of somebody else.
    Warning,
    /// Something is wrong with the relay or its machine.
    Error,
    /// It is so bad that the relay ends.
    Critical,
}

impl Severity {
    /// Returns the word that the log has for it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
        }
    }
}

/// What went wrong.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicErrorCode {
    /// The storage cannot do it.
    StorageUnavailable,
    /// Stored rows cannot be read, or are not those that the storage has counted.
    StorageDamaged,
    /// There is no memory left.
    MemoryExhausted,
    /// A limit is reached.
    LimitExceeded,
    /// The storage cannot make so large a change at once.
    ChangeTooLarge,
    /// A fault of the relay itself.
    Internal,
    /// The TLS handshake has failed.
    TlsFailure,
    /// The other side wants another protocol.
    AlpnMismatch,
    /// The relay did not admit the peer, or does so no longer.
    AdmissionRefused,
    /// Somebody could not prove who he is.
    AuthenticationFailed,
    /// The relay is stopping.
    Cancelled,
    /// The files of the database do not allow it, for this reason.
    FilesystemRejected(FilesystemCause),
    /// An operator ended the session or suspended its account.
    EndedByOperator,
    /// The connection broke off.
    TransportLoss,
    /// The other side sent a malformed line, or more than it may.
    ProtocolError,
    /// The other side reads too slowly, and too much waits for it.
    SlowConsumer,
    /// The relay had no memory for a line of the client for too long.
    ReadStall,
    /// The other side has read nothing for too long.
    WriteStall,
    /// The other side did not answer or register in time.
    Deadline,
    /// An edge has nothing valid any more for the sessions of its clients.
    NetworkReset,
}

impl PublicErrorCode {
    /// What the log says when the storage refuses something.
    #[must_use]
    pub const fn from_storage(error: StorageError) -> Self {
        match error {
            StorageError::LimitExceeded => Self::LimitExceeded,
            StorageError::GrowthRefused => Self::ChangeTooLarge,
            StorageError::FilesystemRejected(cause) => Self::FilesystemRejected(cause),
            StorageError::InvalidEncoding
            | StorageError::UnsupportedVersion
            | StorageError::AuthenticationFailed
            | StorageError::StaleState => Self::StorageDamaged,
            StorageError::Overflow
            | StorageError::AllocationFailed
            | StorageError::QueueFull
            | StorageError::Unavailable
            | StorageError::NoThread
            | StorageError::WriterLocked
            | StorageError::DatabaseNotClosed
            | StorageError::DatabaseRejected
            | StorageError::ResumeMismatch => Self::StorageUnavailable,
        }
    }

    /// What the log says about the end of a connection. A client that quits has done nothing wrong.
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
            CloseReason::NetworkReset => Some(Self::NetworkReset),
            CloseReason::Internal => Some(Self::Internal),
            CloseReason::Shutdown => Some(Self::Cancelled),
        }
    }

    /// Returns the word that the log has for it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::StorageUnavailable => "storage_unavailable",
            Self::StorageDamaged => "storage_damaged",
            Self::MemoryExhausted => "memory_exhausted",
            Self::LimitExceeded => "limit_exceeded",
            Self::ChangeTooLarge => "change_too_large",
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
            Self::NetworkReset => "network_reset",
        }
    }
}

/// A rounded number.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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
    /// Rounds a number.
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

    /// Returns the word that the log has for it.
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

/// A number that tells the lines of the log apart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorrelationNumber(u64);

impl CorrelationNumber {
    /// Returns the number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Numbers the lines, from a random number on.
pub struct CorrelationSource {
    base: u64,
    counter: AtomicU64,
}

impl CorrelationSource {
    /// Starts at this number.
    #[must_use]
    pub const fn new(base: u64) -> Self {
        Self {
            base,
            counter: AtomicU64::new(0),
        }
    }

    /// Starts at a random number.
    pub fn from_os_entropy() -> Result<Self, CryptoError> {
        let mut bytes = [0_u8; 8];
        OsEntropy::fill(&mut bytes)?;
        Ok(Self::new(u64::from_be_bytes(bytes)))
    }

    /// Returns the next number. It may begin again at 0, because it only has to be another one.
    pub fn next(&self) -> CorrelationNumber {
        let offset = self.counter.fetch_add(1, Ordering::Relaxed);
        CorrelationNumber(self.base.wrapping_add(offset))
    }
}

/// Why the request of a client for a login or for its account was refused.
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
    /// Returns the word that the log has for it.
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
    /// A limit is below what is in use.
    BelowUse,
}

impl ReloadRefusalReason {
    /// Returns the word that the log has for it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid_config",
            Self::RestartRequired => "restart_required",
            Self::BelowUse => "below_use",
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

/// One line of the log.
pub struct LogEvent {
    code: LogEventCode,
    severity: Severity,
    utc_second: UtcSecond,
    server_id: ServerId,
    listener_purpose: Option<ListenerPurpose>,
    error_code: Option<PublicErrorCode>,
    count: Option<CountBucket>,
    class: Option<OverloadClass>,
    /// One of the words that the setters allow.
    reason: Option<&'static str>,
    /// The name of a setting, never its value.
    setting: Option<SchemaKey>,
    correlation: CorrelationNumber,
}

impl LogEvent {
    /// Creates an event with the fields that every line has.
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

    /// Attaches the kind of the listener.
    #[must_use]
    pub const fn with_purpose(mut self, purpose: ListenerPurpose) -> Self {
        self.listener_purpose = Some(purpose);
        self
    }

    /// Attaches what went wrong.
    #[must_use]
    pub const fn with_error(mut self, error: PublicErrorCode) -> Self {
        self.error_code = Some(error);
        self
    }

    /// Attaches how many or how much.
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

    /// Returns when it happened.
    #[must_use]
    pub const fn utc_second(&self) -> UtcSecond {
        self.utc_second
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

    fn server_id() -> ServerId {
        ServerId::from_bytes([7; 16])
    }

    #[test]
    fn a_line_has_the_fields_of_its_event_in_a_fixed_order() {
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
    fn the_log_says_why_the_storage_refuses_something_and_the_guide_what_to_do() {
        let guide = include_str!("../../../../docs/operator-guide.md");
        let full = StorageError::FilesystemRejected(FilesystemCause::InsufficientCapacity);
        for (error, label) in [
            (full, "filesystem_insufficient_capacity"),
            (StorageError::LimitExceeded, "limit_exceeded"),
            (StorageError::GrowthRefused, "change_too_large"),
            (StorageError::StaleState, "storage_damaged"),
        ] {
            assert_eq!(PublicErrorCode::from_storage(error).label(), label);
            assert!(guide.contains(&format!("\n| `{label}` | ")), "{label}");
        }
        let failed = PublicErrorCode::from_storage(StorageError::Unavailable);
        assert_eq!(failed.label(), "storage_unavailable");
        assert!(guide.contains("\n| any other | the disk or the file system failed"));
        for cause in FilesystemCause::ALL {
            let error = StorageError::FilesystemRejected(cause);
            let label = PublicErrorCode::from_storage(error).label();
            assert_eq!(label, format!("filesystem_{}", cause.label()));
        }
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
