//! How the program ends when a command did not succeed.

use std::io::{self, Write as _};

use agenc_relay_runtime::offline::{OfflineError, Outcome};

use crate::PROGRAM;

/// The command was refused or failed.
const FAILED: u8 = 1;
/// A part of what the command makes is there, or nobody can tell.
pub(crate) const INCOMPLETE: u8 = 3;

/// What the program says on the standard error output, and its exit code.
#[derive(Debug)]
pub(crate) struct Failure {
    pub(crate) code: u8,
    pub(crate) message: String,
}

impl Failure {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self::with_code(FAILED, message)
    }

    pub(crate) fn with_code(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<OfflineError> for Failure {
    fn from(error: OfflineError) -> Self {
        let code = match error.outcome() {
            Outcome::NothingWritten => FAILED,
            Outcome::Incomplete => INCOMPLETE,
        };
        Self::with_code(code, error.to_string())
    }
}

/// Writes a line to the standard error output. If that fails, the exit code has to say enough.
pub(crate) fn warn(message: &str) {
    let _written = writeln!(io::stderr(), "{PROGRAM}: {message}");
}

/// Writes to the standard output. Somebody may store it, so a full disk is a failure.
pub(crate) fn print(text: &str) -> Result<(), Failure> {
    let mut output = io::stdout().lock();
    output
        .write_all(text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|error| Failure::new(format!("cannot write the output: {error}")))
}

/// Writes what has been done to the standard output. It stays done if that fails.
pub(crate) fn print_done(text: &str) -> Result<(), Failure> {
    print(text).map_err(|failure| {
        let message = format!("everything is done, but {}", failure.message);
        Failure::with_code(INCOMPLETE, message)
    })
}
