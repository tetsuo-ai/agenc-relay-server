//! `arcd storage login-index-rotate-start` and `-finish`: a new key for the index of logins.

use std::path::Path;

use agenc_relay_config::encode_base64url;
use agenc_relay_runtime::offline::{
    LoginIndexRotationError, LoginIndexRotationReceipt, describe_daemon_error,
    execute_login_index_finish, execute_login_index_start, refuse_root,
};

use crate::failure::{Failure, INCOMPLETE, print_done};
use crate::options::{Command, Options, Spec};

const CONFIG: &str = "--config";
const NEW_KEY: &str = "--new-key-file";

pub(crate) const START: Command = Command {
    name: "storage login-index-rotate-start",
    summary: "give the index of logins a new key, first step",
    usage: "\
usage: arcd storage login-index-rotate-start --config <file> --new-key-file <file>
  --config <file>        the configuration file of a stopped coordinator
  --new-key-file <file>  the new key: 32 random bytes in a file with mode 0600",
    options: &[Spec::Value(CONFIG), Spec::Value(NEW_KEY)],
    takes_words: false,
    run: start,
};

pub(crate) const FINISH: Command = Command {
    name: "storage login-index-rotate-finish",
    summary: "drop the old key of the index of logins, second step",
    usage: "\
usage: arcd storage login-index-rotate-finish --config <file>
  --config <file>  the configuration file of a stopped coordinator",
    options: &[Spec::Value(CONFIG)],
    takes_words: false,
    run: finish,
};

fn start(options: Options) -> Result<(), Failure> {
    let config = options.required_path(CONFIG)?;
    let new_key = options.required_path(NEW_KEY)?;
    refuse_root()?;
    let next_step = format!(
        "Before the relay starts again, change in [storage] of {}:\n\
         \x20 login_index_previous_key_file = the present value of login_index_key_file\n\
         \x20 login_index_key_file = \"{}\"",
        config.display(),
        new_key.display(),
    );
    let receipt = execute_login_index_start(&config, &new_key)
        .map_err(|error| failure(&config, &error, &next_step))?;
    print_done(&format!(
        "{}{next_step}\n\
         Every login moves to the new key when its owner next logs in with the password.\n",
        describe(&receipt),
    ))
}

fn finish(options: Options) -> Result<(), Failure> {
    let config = options.required_path(CONFIG)?;
    refuse_root()?;
    let next_step = format!(
        "Before the relay starts again, remove login_index_previous_key_file from {}.",
        config.display()
    );
    let receipt = execute_login_index_finish(&config)
        .map_err(|error| failure(&config, &error, &next_step))?;
    print_done(&format!("{}{next_step}\n", describe(&receipt)))
}

/// `next_step` is what the operator has to do if the change was written.
fn failure(config: &Path, error: &LoginIndexRotationError, next_step: &str) -> Failure {
    match error {
        LoginIndexRotationError::Refused(error) => {
            Failure::new(describe_daemon_error(config, error))
        }
        LoginIndexRotationError::Indeterminate => Failure::with_code(
            INCOMPLETE,
            format!(
                "{error}\nIf arcd check-config says now that the database belongs to other keys, \
                 it was written. {next_step}"
            ),
        ),
        LoginIndexRotationError::NotClosed(_) => {
            Failure::with_code(INCOMPLETE, format!("{error}\n{next_step}"))
        }
        other => Failure::new(other.to_string()),
    }
}

/// The keys by their public names, and the place of the step in the audit log.
fn describe(receipt: &LoginIndexRotationReceipt) -> String {
    let keys = receipt.key_state;
    let mut text = format!(
        "current-key-generation={}\ncurrent-key-id={}\n",
        keys.current_generation(),
        encode_base64url(keys.current_key_id().as_bytes()),
    );
    if let Some((_, entries)) = keys.previous() {
        text.push_str(&format!("logins-with-the-old-key={entries}\n"));
    }
    text.push_str(&format!(
        "audit-sequence={}\naudit-event-hash={}\n",
        receipt.audit.tbs().position.audit_sequence(),
        encode_base64url(&receipt.audit.hash()),
    ));
    text
}

#[cfg(test)]
mod tests {
    use agenc_relay_runtime::daemon::DaemonError;
    use agenc_relay_storage::StorageError;

    use super::*;

    #[test]
    fn a_change_that_may_be_written_has_its_own_code_and_a_next_step() {
        for (error, code) in [
            (
                LoginIndexRotationError::Refused(DaemonError::NoCoordinator),
                1,
            ),
            (LoginIndexRotationError::AlreadyStarted, 1),
            (LoginIndexRotationError::NotStarted, 1),
            (LoginIndexRotationError::EntriesLeft(1), 1),
            (LoginIndexRotationError::CommandPending, 1),
            (LoginIndexRotationError::Indeterminate, 3),
            (
                LoginIndexRotationError::NotClosed(StorageError::Unavailable),
                3,
            ),
        ] {
            let failure = failure(Path::new("/config.toml"), &error, "Change the file.");
            assert_eq!(failure.code, code, "{error:?}");
            let has_next_step = failure.message.ends_with("Change the file.");
            assert_eq!(has_next_step, code == 3, "{error:?}: {}", failure.message);
        }
    }
}
