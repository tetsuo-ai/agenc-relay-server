//! The terminal of the operator.

use std::io::{self, BufRead as _, IsTerminal as _, Write as _};

use agenc_relay_admin::{AdminAuditCheckpoint, AdminAuditPhase, AdminReply, AuditEvent};
use agenc_relay_config::encode_base64url;

use super::YES;
use super::session::Console;
use crate::failure::{Failure, print, print_done};

/// Prints answers on the standard output, and asks on the terminal.
pub(super) struct Terminal {
    /// Agree to everything without asking.
    pub(super) confirm_all: bool,
    /// Print audit records as they are signed and not in words.
    pub(super) records: bool,
}

impl Console for Terminal {
    fn show(&mut self, reply: &AdminReply) -> Result<(), Failure> {
        let text = describe(reply, self.records);
        match reply {
            AdminReply::Done(_) => print_done(&text),
            _ => print(&text),
        }
    }

    fn confirm(&mut self, command: &str) -> Result<(), Failure> {
        if self.confirm_all {
            return Ok(());
        }
        let refused = |reason: &str| Err(Failure::new(format!("nothing was done: {reason}")));
        if !io::stdin().is_terminal() {
            return refused(&format!("the relay wants a confirmation; {YES} gives it"));
        }
        let mut answer = String::new();
        let asked = write!(io::stderr(), "{command}\nType yes to go on: ")
            .and_then(|()| io::stdin().lock().read_line(&mut answer));
        match asked {
            Ok(_) if answer.trim() == "yes" => Ok(()),
            Ok(_) => refused("you did not confirm the command"),
            Err(error) => refused(&error.to_string()),
        }
    }
}

/// One line of an answer for a person to read.
fn describe(reply: &AdminReply, records: bool) -> String {
    match reply {
        AdminReply::Text(text) | AdminReply::Done(text) => format!("{text}\n"),
        AdminReply::Value { name, value } => format!("{name}={value}\n"),
        AdminReply::Time { name, seconds } => format!("{name}={}\n", utc(*seconds)),
        AdminReply::Field { name, text } => format!("{name}={text}\n"),
        AdminReply::Event(event) if records => {
            format!("event {}\n", encode_base64url(&event.encode()))
        }
        AdminReply::Event(event) => describe_event(event),
        AdminReply::Checkpoint(checkpoint) if records => {
            format!("checkpoint {}\n", encode_base64url(&checkpoint.encode()))
        }
        AdminReply::Checkpoint(checkpoint) => describe_checkpoint(checkpoint),
        // The session handles what ends an answer in another way.
        AdminReply::Confirm(_) | AdminReply::Refused(_) | AdminReply::Closing(_) => String::new(),
    }
}

fn describe_event(event: &AuditEvent) -> String {
    let head = format!(
        "event={} time={}",
        event.link().audit_sequence,
        utc(event.created_at())
    );
    match event {
        AuditEvent::Admin(event) => {
            let event = event.tbs();
            let phase = match event.phase {
                AdminAuditPhase::CommittedMutation => "stored",
                AdminAuditPhase::Intent => "started",
                AdminAuditPhase::OutcomeSuccess => "succeeded",
                AdminAuditPhase::OutcomeFailure => "failed",
                AdminAuditPhase::Observed => "answered",
            };
            format!(
                "{head} operator={} {phase}: {}\n",
                event.command.operator_id.to_base64url(),
                event.command.tbs.command
            )
        }
        AuditEvent::Maintenance(event) => {
            let operation = match event.tbs().transition.operation() {
                agenc_relay_admin::MaintenanceOperation::LoginIndexRotateStart => {
                    "login-index-rotate-start"
                }
                agenc_relay_admin::MaintenanceOperation::LoginIndexRotateFinish => {
                    "login-index-rotate-finish"
                }
            };
            format!("{head} maintenance: {operation}\n")
        }
    }
}

fn describe_checkpoint(checkpoint: &AdminAuditCheckpoint) -> String {
    let checkpoint = checkpoint.tbs();
    format!(
        "checkpoint={} time={} deleted events {} to {}\n",
        checkpoint.checkpoint_sequence,
        utc(checkpoint.created_at),
        checkpoint.deleted_first_sequence,
        checkpoint.deleted_last_sequence
    )
}

/// Writes a Unix second as date and time.
///
/// Years start in March here, so that the leap day is the last day of one.
fn utc(seconds: u64) -> String {
    let (days, second) = (seconds / 86_400, seconds % 86_400);
    // The day 0 is now 1 March of the year 0. A cycle of 400 years has 146,097 days.
    let shifted = days + 719_468;
    let (cycle, day) = (shifted / 146_097, shifted % 146_097);
    let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
    let day = day - (365 * year + year / 4 - year / 100);
    let month = (5 * day + 2) / 153;
    let day = day - (153 * month + 2) / 5 + 1;
    let (month, next_year) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    format!(
        "{:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        cycle * 400 + year + next_year,
        second / 3_600,
        second % 3_600 / 60,
        second % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_is_written_as_people_read_it() {
        for (seconds, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_799, "2000-02-29T23:59:59Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_735_689_599, "2024-12-31T23:59:59Z"),
            (1_798_156_800, "2026-12-25T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(utc(seconds), text);
        }
    }

    #[test]
    fn figures_and_texts_are_printed_one_to_a_line() {
        let value = AdminReply::Value {
            name: "sessions".to_owned(),
            value: 7,
        };
        assert_eq!(describe(&value, false), "sessions=7\n");
        let time = AdminReply::Time {
            name: "suspended_until".to_owned(),
            seconds: 1_798_156_800,
        };
        let expected = "suspended_until=2026-12-25T00:00:00Z\n";
        assert_eq!(describe(&time, false), expected);
        let field = AdminReply::Field {
            name: "nickname".to_owned(),
            text: "Alice".to_owned(),
        };
        assert_eq!(describe(&field, false), "nickname=Alice\n");
        let text = AdminReply::Text("Good morning".to_owned());
        assert_eq!(describe(&text, false), "Good morning\n");
    }
}
