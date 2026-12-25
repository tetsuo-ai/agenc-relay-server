//! `arcd serve`: the relay itself.

use agenc_relay_runtime::daemon::{DaemonExit, RESTART_EXIT_CODE, serve};
use agenc_relay_runtime::offline::describe_daemon_error;

use crate::failure::Failure;
use crate::options::{Command, Options, Spec};

const CONFIG: &str = "--config";

pub(crate) const COMMAND: Command = Command {
    name: "serve",
    summary: "run the relay",
    usage: "usage: arcd serve --config <file>",
    options: &[Spec::Value(CONFIG)],
    takes_words: false,
    run,
};

fn run(options: Options) -> Result<(), Failure> {
    let config_file = options.required_path(CONFIG)?;
    match serve(&config_file) {
        Ok(DaemonExit::Stopped) => Ok(()),
        Ok(DaemonExit::RestartRequested) => Err(Failure::with_code(
            RESTART_EXIT_CODE,
            "an operator wants the relay to start again",
        )),
        Err(error) => Err(Failure::new(describe_daemon_error(&config_file, &error))),
    }
}
