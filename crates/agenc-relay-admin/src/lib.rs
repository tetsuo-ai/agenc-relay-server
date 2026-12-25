#![forbid(unsafe_code)]

//! The protocol with which operators administer a running relay, and the audit log of what they
//! did.
//!
//! Both halves are here, without sockets: [`AdminSession`] for the relay and [`AdminClient`] for
//! the operator. The caller of either half owns the connection, the clock and the random bytes.
//!
//! # Connection
//!
//! An operator connects over the Unix socket of the relay, where the kernel names the user, or
//! over TLS, where the operator is known by the TLS key. Both ends then exchange lines of UTF-8
//! text that end with CRLF. Every line that this crate writes or reads is complete with its CRLF.
//! An operator never sends more than [`MAX_ADMIN_LINE_BYTES`] in one line, and a relay never more
//! than [`MAX_ADMIN_OUTPUT_LINE_BYTES`].
//!
//! # Login
//!
//! 1. The relay sends `NOTE OPER CHALLENGE <session> :<text>` with a random name for the session.
//! 2. The operator sends `OPER <public key> <signature>`. The signature covers the relay, the
//!    session and the connection ([`AdminTransport`]).
//! 3. The relay looks for an [`OperatorRecord`] with the fingerprint of the key that also allows
//!    the connection, and checks the signature. It answers `NOTE OPER OK` or `FAIL OPER`.
//!
//! # Commands
//!
//! Every command is one line: `@+agenc.ag/admin=<counter>.<signature> <command>`. The signature
//! covers the relay, the session, the counter and the command, so a line is good once and in one
//! place. [`AdminCommand`] lists the commands. The relay takes one at a time.
//!
//! Every line of the answer names the verb of the command, and the last one tells how it ended:
//! see [`AdminReply`].
//!
//! # Confirmation
//!
//! A dangerous command does nothing at first. The relay answers `NOTE <verb> CONFIRM <token>`,
//! and the operator has one minute to send the same command again with the token as a second tag,
//! `;+agenc.ag/confirm=<token>`. The signature covers the token as well.
//!
//! # Audit log
//!
//! The relay records every command that it carries out, except `PING`, together with the signature
//! of the operator in an [`AdminAuditEvent`] that it signs itself. An action such as `KILL` is
//! recorded before it starts and when it has ended, also if it failed. Any other command leaves no
//! record if it is refused, and neither does one that the operator may not give or that still waits
//! for its confirmation. Offline maintenance adds a [`MaintenanceAuditEvent`]. All events form one
//! chain of hashes, and an [`AdminAuditCheckpoint`] takes the place of events that are deleted.

mod answer;
mod audit;
mod client;
mod command;
mod encoding;
mod error;
mod line;
mod login;
mod operator;
mod session;
mod show;
mod signed;
mod stats;

pub use answer::{AdminRefusal, AdminReply, render_closing};
pub use audit::{
    AdminAuditCheckpoint, AdminAuditCheckpointTbs, AdminAuditEvent, AdminAuditEventTbs,
    AdminAuditPhase, AuditChainCursor, AuditContent, AuditEvent, AuditLink, AuditRecord,
    MAX_AUDIT_EVENT_BYTES, MAX_AUDIT_EXPORT_RECORDS, MaintenanceAuditEvent,
    MaintenanceAuditEventTbs, MaintenanceAuditPosition, MaintenanceAuditScope, MaintenanceKeyState,
    MaintenanceOperation, MaintenanceTransition, render_export,
};
pub use client::AdminClient;
pub use command::{AdminCommand, AuditRange, MAX_ADMIN_REASON_BYTES, Reason, SuspensionSeconds};
pub use encoding::{decode_fixed_base64url, encode_base64url};
pub use error::{AdminCloseReason, AdminError};
pub use line::{
    AdminLine, ConfirmationToken, MAX_ADMIN_COMMAND_BYTES, MAX_ADMIN_LINE_BYTES,
    MAX_ADMIN_OUTPUT_LINE_BYTES, MAX_ADMIN_TAG_PREFIX_BYTES, MAX_AUDIT_EXPORT_BYTES,
};
pub use login::{ADMIN_EXPORTER_LABEL, AdminSessionId, AdminTransport, LOGIN_VERB, RelayIdentity};
pub use operator::{AdminPeer, OperatorRecord, OperatorRegistry};
pub use session::{AdminCommandEvent, AdminEvent, AdminSession};
pub use show::ShowTarget;
pub use signed::{AdminCommandTbs, SignedCommand};
pub use stats::{STATS_SIXTY_SECOND_BUCKETS, StatsSelector, render_statistics};
