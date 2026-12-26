//! The lines with which a relay answers.

use crate::audit::{AdminAuditCheckpoint, AuditEvent, AuditRecord};
use crate::command::parse_number;
use crate::encoding::{decode_base64url, encode_base64url};
use crate::line::{MAX_ADMIN_OUTPUT_LINE_BYTES, line_text};
use crate::{AdminCloseReason, AdminError, ConfirmationToken, LOGIN_VERB};

/// Why a relay did not carry a command out.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdminRefusal {
    /// The operator lacks the permission, or may not log in.
    Privileges,
    /// The token is wrong, too old, already used, or was given out for another command.
    Confirmation,
    /// The relay has too much else to do, or it is about to stop.
    Busy,
    /// The user, account, channel or relay does not exist or does not allow the action.
    InvalidTarget,
    /// The relay is not set up for this command.
    Unavailable,
    /// The time of the key that signs the audit log is over or has not begun, so nothing can be
    /// recorded.
    AuditKeyExpired,
    /// The time of the key that signs the backups is over or has not begun, so no backup could be
    /// restored.
    BackupKeyExpired,
    /// The clock of the relay does not tell the time, so nothing can be recorded.
    NoClock,
    /// The database could not store the change or the audit event, or not read what was asked for.
    StorageUnavailable,
    /// The new configuration needs a restart.
    RestartRequired,
    /// The new configuration has errors.
    InvalidConfig,
    /// The answer would be too long. Ask for a smaller part.
    TooLarge,
}

impl AdminRefusal {
    /// Every refusal.
    pub const ALL: [Self; 12] = [
        Self::Privileges,
        Self::Confirmation,
        Self::Busy,
        Self::InvalidTarget,
        Self::Unavailable,
        Self::AuditKeyExpired,
        Self::BackupKeyExpired,
        Self::NoClock,
        Self::StorageUnavailable,
        Self::RestartRequired,
        Self::InvalidConfig,
        Self::TooLarge,
    ];

    /// The name in the line.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Privileges => "PRIVILEGES",
            Self::Confirmation => "CONFIRMATION",
            Self::Busy => "BUSY",
            Self::InvalidTarget => "INVALID_TARGET",
            Self::Unavailable => "UNAVAILABLE",
            Self::AuditKeyExpired => "AUDIT_KEY_EXPIRED",
            Self::BackupKeyExpired => "BACKUP_KEY_EXPIRED",
            Self::NoClock => "NO_CLOCK",
            Self::StorageUnavailable => "STORAGE_UNAVAILABLE",
            Self::RestartRequired => "RESTART_REQUIRED",
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::TooLarge => "TOO_LARGE",
        }
    }

    /// One sentence for the operator.
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Privileges => "You may not do this",
            Self::Confirmation => "The confirmation is wrong or too old",
            Self::Busy => "The relay is busy, try again",
            Self::InvalidTarget => "The target does not exist or does not allow this",
            Self::Unavailable => "This relay is not set up for the command",
            Self::AuditKeyExpired => "The audit key does not count now, so nothing can be recorded",
            Self::BackupKeyExpired => {
                "The backup key does not count now, so the backup could not be restored"
            }
            Self::NoClock => "The clock of the machine is wrong",
            Self::StorageUnavailable => "The database is not available",
            Self::RestartRequired => "The new configuration needs a restart",
            Self::InvalidConfig => "The new configuration has errors",
            Self::TooLarge => "The answer would be too long, ask for a smaller part",
        }
    }
}

/// One line of the answer to the login or to a command.
///
/// Every line starts with `NOTE <verb>` or `FAIL <verb>`, the verb of the command that it answers.
/// Only a relay that closes the connection says so with `ERROR` instead.
pub enum AdminReply {
    /// `NOTE <verb> TEXT :<text>`: a line of text.
    Text(String),
    /// `NOTE <verb> VALUE <name> <value>`: one figure.
    Value {
        /// What it counts.
        name: String,
        /// The number.
        value: u64,
    },
    /// `NOTE <verb> TIME <name> <seconds>`: a moment, in seconds since 1970.
    Time {
        /// What happens then.
        name: String,
        /// The second.
        seconds: u64,
    },
    /// `NOTE <verb> FIELD <name> :<text>`: a text that has a name.
    Field {
        /// What the text is.
        name: String,
        /// The text.
        text: String,
    },
    /// `NOTE <verb> CHECKPOINT <record>`: a checkpoint of the audit log.
    Checkpoint(Box<AdminAuditCheckpoint>),
    /// `NOTE <verb> EVENT <record>`: an event of the audit log.
    Event(Box<AuditEvent>),
    /// `NOTE <verb> OK :<text>`: the command is done. This ends the answer.
    Done(String),
    /// `NOTE <verb> CONFIRM <token> :<text>`: nothing happened yet. The relay wants the command
    /// again, with this token. This ends the answer.
    Confirm(ConfirmationToken),
    /// `FAIL <verb> <code> :<text>`: the command was refused or failed. This ends the answer.
    Refused(AdminRefusal),
    /// `ERROR :<text>`: the relay closes the connection. This ends the answer.
    Closing(String),
}

impl AdminReply {
    /// Whether nothing more follows for the same command.
    #[must_use]
    pub const fn ends_answer(&self) -> bool {
        match self {
            Self::Text(_)
            | Self::Value { .. }
            | Self::Time { .. }
            | Self::Field { .. }
            | Self::Checkpoint(_)
            | Self::Event(_) => false,
            Self::Done(_) | Self::Confirm(_) | Self::Refused(_) | Self::Closing(_) => true,
        }
    }

    /// Writes the line for the command with this verb.
    ///
    /// Control characters in a text become spaces.
    #[must_use]
    pub fn render(&self, verb: &str) -> String {
        match self {
            Self::Text(text) => render_text(&format!("NOTE {verb} TEXT"), text),
            Self::Value { name, value } => format!("NOTE {verb} VALUE {name} {value}\r\n"),
            Self::Time { name, seconds } => format!("NOTE {verb} TIME {name} {seconds}\r\n"),
            Self::Field { name, text } => render_text(&format!("NOTE {verb} FIELD {name}"), text),
            Self::Checkpoint(checkpoint) => render_checkpoint(checkpoint),
            Self::Event(event) => render_event(event),
            Self::Done(text) => render_text(&format!("NOTE {verb} OK"), text),
            Self::Confirm(token) => render_confirm(verb, token),
            Self::Refused(refusal) => {
                render_text(&format!("FAIL {verb} {}", refusal.code()), refusal.text())
            }
            Self::Closing(text) => render_closing(text),
        }
    }

    /// Reads a line. `verb` names the command that waits for an answer.
    pub(crate) fn parse(line: &[u8], verb: Option<&str>) -> Result<Self, AdminError> {
        let line = line_text(line, MAX_ADMIN_OUTPUT_LINE_BYTES)?;
        if let Some(text) = line.strip_prefix("ERROR :") {
            return Ok(Self::Closing(text.to_owned()));
        }
        let (head, about, kind, rest) = split_line(line).ok_or(AdminError::Line)?;
        if verb != Some(about) {
            return Err(AdminError::Line);
        }
        let text = rest.strip_prefix(':').ok_or(AdminError::Line);
        match (head, kind) {
            ("NOTE", "TEXT") => Ok(Self::Text(text?.to_owned())),
            ("NOTE", "OK") => Ok(Self::Done(text?.to_owned())),
            ("NOTE", "VALUE") => {
                let (name, value) = split_name(rest)?;
                let value = parse_number(value).ok_or(AdminError::Line)?;
                Ok(Self::Value { name, value })
            }
            ("NOTE", "TIME") => {
                let (name, seconds) = split_name(rest)?;
                let seconds = parse_number(seconds).ok_or(AdminError::Line)?;
                Ok(Self::Time { name, seconds })
            }
            ("NOTE", "FIELD") => {
                let (name, text) = split_name(rest)?;
                let text = text.strip_prefix(':').ok_or(AdminError::Line)?.to_owned();
                Ok(Self::Field { name, text })
            }
            ("NOTE", "CONFIRM") => {
                let (token, _) = rest.split_once(" :").ok_or(AdminError::Line)?;
                ConfirmationToken::parse(token).map(Self::Confirm)
            }
            ("NOTE", "CHECKPOINT") => {
                let record = AuditRecord::decode_exact(&decode_base64url(rest)?)?;
                Ok(Self::Checkpoint(Box::new(record)))
            }
            ("NOTE", "EVENT") => {
                let event = AuditEvent::decode_exact(&decode_base64url(rest)?)?;
                Ok(Self::Event(Box::new(event)))
            }
            ("FAIL", code) => {
                text?;
                AdminRefusal::ALL
                    .into_iter()
                    .find(|refusal| refusal.code() == code)
                    .map(Self::Refused)
                    .ok_or(AdminError::Line)
            }
            _ => Err(AdminError::Line),
        }
    }
}

/// Splits a line into its first three words and the rest.
fn split_line(line: &str) -> Option<(&str, &str, &str, &str)> {
    let (head, rest) = line.split_once(' ')?;
    let (verb, rest) = rest.split_once(' ')?;
    let (kind, rest) = rest.split_once(' ')?;
    Some((head, verb, kind, rest))
}

/// Splits what follows the kind of a line into a name and its value.
fn split_name(rest: &str) -> Result<(String, &str), AdminError> {
    let (name, value) = rest.split_once(' ').ok_or(AdminError::Line)?;
    Ok((name.to_owned(), value))
}

/// Writes the last line of a connection that the relay closes: `ERROR :<text>`.
#[must_use]
pub fn render_closing(text: &str) -> String {
    render_text("ERROR", text)
}

impl AdminCloseReason {
    /// Writes the last line that the operator gets. A failed login does not say what was wrong.
    #[must_use]
    pub fn last_line(self) -> String {
        match self {
            Self::UnknownOperator | Self::WrongLogin => {
                AdminReply::Refused(AdminRefusal::Privileges).render(LOGIN_VERB)
            }
            Self::MalformedLine | Self::WrongCounter | Self::WrongSignature | Self::Revoked => {
                render_closing(&self.to_string())
            }
        }
    }
}

pub(crate) fn render_confirm(verb: &str, token: &ConfirmationToken) -> String {
    let token = token.to_base64url();
    format!("NOTE {verb} CONFIRM {token} :Repeat the command with this token\r\n")
}

pub(crate) fn render_checkpoint(checkpoint: &AdminAuditCheckpoint) -> String {
    let record = encode_base64url(&checkpoint.encode());
    format!("NOTE AUDIT CHECKPOINT {record}\r\n")
}

pub(crate) fn render_event(event: &AuditEvent) -> String {
    let record = encode_base64url(&event.encode());
    format!("NOTE AUDIT EVENT {record}\r\n")
}

fn render_text(head: &str, text: &str) -> String {
    let text = text.replace(char::is_control, " ");
    format!("{head} :{text}\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(line: &str, verb: Option<&str>) -> Result<String, AdminError> {
        AdminReply::parse(line.as_bytes(), verb)
            .map(|reply| reply.render(verb.unwrap_or("nothing")))
    }

    #[test]
    fn every_line_is_read_as_it_was_written() {
        let token = || ConfirmationToken::from_bytes([1; 16]);
        for (reply, ends, line) in [
            (
                AdminReply::Text("Good morning: 1".to_owned()),
                false,
                "NOTE MOTD TEXT :Good morning: 1\r\n",
            ),
            (
                AdminReply::Text(String::new()),
                false,
                "NOTE MOTD TEXT :\r\n",
            ),
            (
                AdminReply::Value {
                    name: "active_peers".to_owned(),
                    value: 7,
                },
                false,
                "NOTE MOTD VALUE active_peers 7\r\n",
            ),
            (
                AdminReply::Time {
                    name: "suspended_until".to_owned(),
                    seconds: 1_798_156_800,
                },
                false,
                "NOTE MOTD TIME suspended_until 1798156800\r\n",
            ),
            (
                AdminReply::Field {
                    name: "session".to_owned(),
                    text: "AQEB :Alice".to_owned(),
                },
                false,
                "NOTE MOTD FIELD session :AQEB :Alice\r\n",
            ),
            (
                AdminReply::Done("Stopping".to_owned()),
                true,
                "NOTE MOTD OK :Stopping\r\n",
            ),
            (
                AdminReply::Confirm(token()),
                true,
                "NOTE MOTD CONFIRM AQEBAQEBAQEBAQEBAQEBAQ :Repeat the command with this token\r\n",
            ),
            (
                AdminReply::Refused(AdminRefusal::InvalidTarget),
                true,
                "FAIL MOTD INVALID_TARGET :The target does not exist or does not allow this\r\n",
            ),
            (
                AdminReply::Closing("Server shutting down".to_owned()),
                true,
                "ERROR :Server shutting down\r\n",
            ),
        ] {
            assert_eq!(reply.render("MOTD"), line);
            assert_eq!(read(line, Some("MOTD")).as_deref(), Ok(line));
            assert_eq!(reply.ends_answer(), ends, "{line}");
        }
    }

    #[test]
    fn every_refusal_has_a_code() {
        for refusal in AdminRefusal::ALL {
            let line = AdminReply::Refused(refusal).render("KILL");
            let read = AdminReply::parse(line.as_bytes(), Some("KILL"));
            assert!(matches!(read, Ok(AdminReply::Refused(read)) if read == refusal));
        }
    }

    #[test]
    fn a_text_never_breaks_a_line() {
        let text = "one\r\ntwo\tthree\u{1b}[0m\u{85}";
        assert_eq!(
            AdminReply::Text(text.to_owned()).render("MOTD"),
            "NOTE MOTD TEXT :one  two three [0m \r\n"
        );
        assert_eq!(render_closing("a\nb"), "ERROR :a b\r\n");
    }

    #[test]
    fn a_line_has_to_fit_the_open_command() {
        let line = "NOTE MOTD OK :\r\n";
        assert!(read(line, Some("MOTD")).is_ok());
        assert_eq!(read(line, Some("TIME")), Err(AdminError::Line));
        assert_eq!(read(line, None), Err(AdminError::Line));
        // A relay may close the connection at any time.
        assert!(read("ERROR :bye\r\n", None).is_ok());
    }

    #[test]
    fn malformed_lines_are_refused() {
        for line in [
            "",
            "\r\n",
            "NOTE\r\n",
            "NOTE  OK :\r\n",
            "NOTE MOTD\r\n",
            "NOTE MOTD OK\r\n",
            "NOTE MOTD OK :",
            "NOTE MOTD OK :\n",
            "NOTE MOTD OK :a\rb\r\n",
            "NOTE MOTD OK :a\u{9b}b\r\n",
            "NOTE MOTD OK done\r\n",
            "NOTE MOTD TEXT hello\r\n",
            "NOTE MOTD NEWS :hello\r\n",
            "WARN MOTD OK :\r\n",
            "note motd ok :\r\n",
            "NOTE MOTD VALUE 7\r\n",
            "NOTE MOTD VALUE peers\r\n",
            "NOTE MOTD VALUE peers seven\r\n",
            "NOTE MOTD VALUE peers 07\r\n",
            "NOTE MOTD VALUE peers 7 8\r\n",
            "NOTE MOTD TIME until\r\n",
            "NOTE MOTD TIME until soon\r\n",
            "NOTE MOTD TIME until 07\r\n",
            "NOTE MOTD FIELD name\r\n",
            "NOTE MOTD FIELD name Alice\r\n",
            "NOTE MOTD FIELD one two :Alice\r\n",
            "NOTE MOTD CONFIRM AQEBAQEBAQEBAQEBAQEBAQ\r\n",
            "NOTE MOTD CONFIRM AQEBAQEBAQEBAQEBAQEBAR :\r\n",
            "NOTE MOTD CONFIRM AQEB :\r\n",
            "NOTE MOTD EVENT AAAA\r\n",
            "NOTE MOTD CHECKPOINT AAAA\r\n",
            "NOTE MOTD CHECKPOINT :\r\n",
            "FAIL MOTD BUSY\r\n",
            "FAIL MOTD BUSY now\r\n",
            "FAIL MOTD OUT_OF_COFFEE :\r\n",
            "ERROR\r\n",
            "ERROR bye\r\n",
        ] {
            assert!(read(line, Some("MOTD")).is_err(), "{line:?}");
        }
        let longest = MAX_ADMIN_OUTPUT_LINE_BYTES - "NOTE MOTD TEXT :\r\n".len();
        for (length, accepted) in [(longest, true), (longest + 1, false)] {
            let line = AdminReply::Text("a".repeat(length)).render("MOTD");
            assert_eq!(read(&line, Some("MOTD")).is_ok(), accepted);
        }
    }

    #[test]
    fn a_failed_login_does_not_say_what_was_wrong() {
        for (reason, line) in [
            (
                AdminCloseReason::UnknownOperator,
                "FAIL OPER PRIVILEGES :You may not do this\r\n",
            ),
            (
                AdminCloseReason::WrongLogin,
                "FAIL OPER PRIVILEGES :You may not do this\r\n",
            ),
            (AdminCloseReason::MalformedLine, "ERROR :malformed line\r\n"),
            (
                AdminCloseReason::WrongCounter,
                "ERROR :wrong command counter\r\n",
            ),
            (
                AdminCloseReason::WrongSignature,
                "ERROR :wrong command signature\r\n",
            ),
            (AdminCloseReason::Revoked, "ERROR :operator revoked\r\n"),
        ] {
            assert_eq!(reason.last_line(), line);
        }
    }
}
