#![forbid(unsafe_code)]

//! The program `arcd`: the relay itself, and the commands with which an operator sets it up, looks
//! after it and administers it while it runs.

mod admin;
mod check_config;
mod failure;
mod identity;
mod init;
mod invitation;
mod login_index;
mod onboarding;
mod options;
mod restore;
mod serve;
mod version;

use std::ffi::OsString;
use std::process::ExitCode;

use failure::{Failure, print};
use options::{Command, Options};

const PROGRAM: &str = "arcd";

/// More memory than any command maps, except the relay itself. That looks at the limit for locked
/// memory again when it knows its configuration.
const COMMAND_ADDRESS_SPACE_BYTES: u64 = 1_073_741_824;

/// Every command, in the order in which an operator needs them.
const COMMANDS: [&Command; 11] = [
    &init::COMMAND,
    &identity::COMMAND,
    &check_config::COMMAND,
    &serve::COMMAND,
    &admin::COMMAND,
    &onboarding::COMMAND,
    &invitation::COMMAND,
    &restore::COMMAND,
    &login_index::START,
    &login_index::FINISH,
    &version::COMMAND,
];

fn main() -> ExitCode {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    match run(&arguments) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("{PROGRAM}: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

fn run(arguments: &[OsString]) -> Result<(), Failure> {
    match arguments {
        [argument] if argument == "--help" => return print(&overview()),
        [argument] if argument == "--version" => return version::print_version(false),
        _ => {}
    }
    let Some((command, arguments)) = select(arguments) else {
        return Err(unknown(arguments));
    };
    if matches!(arguments, [argument] if argument == "--help") {
        return print(&format!("{}\n", command.usage));
    }
    // Every command may read keys. Without the right to lock memory it works all the same; the
    // relay itself is as strict as its configuration says.
    let _outcome = agenc_relay_config::apply_process_hardening(COMMAND_ADDRESS_SPACE_BYTES);
    (command.run)(Options::parse(command, arguments)?)
}

/// Finds the command that the first words name, and what follows them.
fn select(arguments: &[OsString]) -> Option<(&'static Command, &[OsString])> {
    COMMANDS.into_iter().find_map(|command| {
        let words = command.name.split(' ');
        let (name, rest) = arguments.split_at_checked(words.clone().count())?;
        name.iter()
            .map(OsString::as_os_str)
            .eq(words)
            .then_some((command, rest))
    })
}

/// Names what was called and lists what can be.
fn unknown(arguments: &[OsString]) -> Failure {
    let words = arguments
        .iter()
        .take_while(|word| !word.as_encoded_bytes().starts_with(b"-"))
        .map(|word| word.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    let mistake = if words.is_empty() {
        "a command is missing".to_owned()
    } else {
        format!("{words}: there is no such command")
    };
    Failure::new(format!("{mistake}\n{}", overview().trim_end()))
}

fn overview() -> String {
    let mut text = format!("usage: {PROGRAM} <command> [options]\ncommands:\n");
    for command in COMMANDS {
        text.push_str(&format!("  {:35}  {}\n", command.name, command.summary));
    }
    text.push_str(&format!(
        "{PROGRAM} <command> --help shows the options of a command\n"
    ));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(arguments: &[&str]) -> Option<String> {
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        run(&arguments).err().map(|failure| failure.message)
    }

    #[test]
    fn every_usage_names_the_command_and_all_of_its_options() {
        for command in COMMANDS {
            let call = format!("usage: {PROGRAM} {}", command.name);
            assert!(command.usage.starts_with(&call), "{}", command.name);
            for option in command.options {
                let option = option.name();
                assert!(command.usage.contains(option), "{}: {option}", command.name);
            }
        }
    }

    #[test]
    fn a_usage_mistake_shows_the_usage_of_the_command_that_was_called() {
        for command in COMMANDS {
            let mut words = command.name.split(' ').collect::<Vec<_>>();
            words.push("--unknown");
            let expected = format!("--unknown does not belong here\n{}", command.usage);
            assert_eq!(message(&words), Some(expected));
        }
    }

    #[test]
    fn a_wrong_command_is_named_and_all_commands_are_listed() {
        for (arguments, mistake) in [
            (&[][..], "a command is missing"),
            (&["unknown"], "unknown: there is no such command"),
            (&["storage"], "storage: there is no such command"),
            (
                &["storage", "unknown", "--config", "/c"],
                "storage unknown: there is no such command",
            ),
            (&["--version", "extra"], "a command is missing"),
        ] {
            let message = message(arguments).unwrap_or_default();
            assert_eq!(message.lines().next(), Some(mistake));
            for command in COMMANDS {
                assert!(message.contains(command.name), "{arguments:?}: {message}");
            }
        }
    }
}
