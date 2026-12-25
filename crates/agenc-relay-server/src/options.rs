//! The commands of the program, and how it reads their options.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use agenc_relay_config::{ConfigError, trust_service_account};

use crate::failure::Failure;

/// The option for root, who may not trust the files of just any account.
pub(crate) const SERVICE_USER: &str = "--service-user";

/// One command of the program.
pub(crate) struct Command {
    /// The words that select it.
    pub(crate) name: &'static str,
    /// What it does, in a few words.
    pub(crate) summary: &'static str,
    /// How it is called.
    pub(crate) usage: &'static str,
    /// The options that it knows.
    pub(crate) options: &'static [Spec],
    /// Whether words that are not options may follow.
    pub(crate) takes_words: bool,
    pub(crate) run: fn(Options) -> Result<(), Failure>,
}

/// One option of a command.
#[derive(Clone, Copy)]
pub(crate) enum Spec {
    /// It needs a value.
    Value(&'static str),
    /// It stands alone.
    Flag(&'static str),
}

impl Spec {
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Value(name) | Self::Flag(name) => name,
        }
    }
}

/// What the user wrote behind the name of a command.
pub(crate) struct Options {
    usage: &'static str,
    values: BTreeMap<&'static str, OsString>,
    words: Vec<OsString>,
}

impl Options {
    /// Reads the options in any order. Every option may occur once.
    pub(crate) fn parse(command: &Command, arguments: &[OsString]) -> Result<Self, Failure> {
        let mut options = Self {
            usage: command.usage,
            values: BTreeMap::new(),
            words: Vec::new(),
        };
        let find = |argument: &OsStr| {
            command
                .options
                .iter()
                .find(|spec| argument == spec.name())
                .copied()
        };
        let mut rest = arguments.iter();
        while let Some(argument) = rest.next() {
            let Some(spec) = find(argument) else {
                if command.takes_words && !argument.as_encoded_bytes().starts_with(b"--") {
                    options.words.push(argument.clone());
                    options.words.extend(rest.cloned());
                    break;
                }
                let argument = argument.display();
                return Err(options.wrong_usage(&format!("{argument} does not belong here")));
            };
            let value = match spec {
                Spec::Flag(_) => OsString::new(),
                Spec::Value(name) => rest
                    .next()
                    .filter(|value| !value.is_empty() && find(value).is_none())
                    .cloned()
                    .ok_or_else(|| options.refuse(name, "a value is missing"))?,
            };
            if options.values.insert(spec.name(), value).is_some() {
                return Err(options.refuse(spec.name(), "the option is given twice"));
            }
        }
        Ok(options)
    }

    /// The command was called in a way that makes no sense.
    pub(crate) fn wrong_usage(&self, reason: &str) -> Failure {
        Failure::new(format!("{reason}\n{}", self.usage))
    }

    /// Something is wrong with one option.
    pub(crate) fn refuse(&self, option: &str, reason: &str) -> Failure {
        self.wrong_usage(&format!("{option}: {reason}"))
    }

    pub(crate) fn has(&self, option: &str) -> bool {
        self.values.contains_key(option)
    }

    /// The path that an option names. A relative one starts at the current directory.
    pub(crate) fn path(&self, option: &'static str) -> Result<Option<PathBuf>, Failure> {
        self.values
            .get(option)
            .map(|value| {
                std::path::absolute(value).map_err(|error| self.refuse(option, &error.to_string()))
            })
            .transpose()
    }

    pub(crate) fn required_path(&self, option: &'static str) -> Result<PathBuf, Failure> {
        self.path(option)?.ok_or_else(|| self.missing(option))
    }

    pub(crate) fn text(&self, option: &'static str) -> Result<Option<&str>, Failure> {
        self.values
            .get(option)
            .map(|value| {
                value
                    .to_str()
                    .ok_or_else(|| self.refuse(option, "the value is not UTF-8"))
            })
            .transpose()
    }

    pub(crate) fn required_text(&self, option: &'static str) -> Result<&str, Failure> {
        self.text(option)?.ok_or_else(|| self.missing(option))
    }

    /// Reads the value of an option with `parse`. `expected` tells what it has to be.
    pub(crate) fn parsed<T, E>(
        &self,
        option: &'static str,
        expected: &str,
        parse: impl FnOnce(&str) -> Result<T, E>,
    ) -> Result<Option<T>, Failure> {
        self.text(option)?
            .map(|text| parse(text).map_err(|_| self.refuse(option, expected)))
            .transpose()
    }

    pub(crate) fn missing(&self, option: &str) -> Failure {
        self.wrong_usage(&format!("{option} is missing"))
    }

    /// The words behind the options, joined by spaces.
    pub(crate) fn words(&self) -> Result<String, Failure> {
        self.words
            .iter()
            .map(|word| word.to_str())
            .collect::<Option<Vec<_>>>()
            .map(|words| words.join(" "))
            .ok_or_else(|| self.wrong_usage("the command is not UTF-8"))
    }

    /// Lets root use the files of the account that [`SERVICE_USER`] names. This has to happen
    /// before any file is opened.
    pub(crate) fn trust_service_user(&self) -> Result<(), Failure> {
        let Some(name) = self.text(SERVICE_USER)? else {
            return Ok(());
        };
        trust_service_account(name)
            .map(|_uid| ())
            .map_err(|error| match error {
                ConfigError::HostControl => {
                    self.refuse(SERVICE_USER, "only root can use the files of others")
                }
                ConfigError::File(fault) => {
                    self.refuse(SERVICE_USER, &format!("cannot use /etc/passwd: {fault}"))
                }
                _ => self.refuse(SERVICE_USER, "/etc/passwd has no such account"),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST: Command = Command {
        name: "test",
        summary: "",
        usage: "usage: arcd test",
        options: &[Spec::Value("--one"), Spec::Flag("--flag")],
        takes_words: false,
        run: |_| Ok(()),
    };

    const WITH_WORDS: Command = Command {
        takes_words: true,
        ..TEST
    };

    fn parse(command: &Command, arguments: &[&str]) -> Result<Options, String> {
        let arguments = arguments.iter().map(OsString::from).collect::<Vec<_>>();
        Options::parse(command, &arguments).map_err(|failure| failure.message)
    }

    #[test]
    fn options_may_come_in_any_order() -> Result<(), String> {
        for arguments in [["--flag", "--one", "value"], ["--one", "value", "--flag"]] {
            let options = parse(&TEST, &arguments)?;
            assert!(options.has("--flag"));
            assert_eq!(options.text("--one").ok().flatten(), Some("value"));
        }
        Ok(())
    }

    #[test]
    fn a_mistake_names_the_option_and_shows_the_usage() {
        for (arguments, reason) in [
            (&["--one"][..], "--one: a value is missing"),
            (&["--one", ""], "--one: a value is missing"),
            (&["--one", "--flag"], "--one: a value is missing"),
            (&["--unknown"], "--unknown does not belong here"),
            (&["word"], "word does not belong here"),
            (&["--flag", "--flag"], "--flag: the option is given twice"),
            (
                &["--one", "a", "--one", "b"],
                "--one: the option is given twice",
            ),
        ] {
            assert_eq!(
                parse(&TEST, arguments).err(),
                Some(format!("{reason}\nusage: arcd test"))
            );
        }
    }

    #[test]
    fn an_identifier_may_start_with_hyphens() -> Result<(), String> {
        let options = parse(&TEST, &["--one", "--AbCdEfGhIjKlMnOpQrSt"])?;
        assert_eq!(
            options.text("--one").ok().flatten(),
            Some("--AbCdEfGhIjKlMnOpQrSt")
        );
        Ok(())
    }

    #[test]
    fn a_relative_path_starts_at_the_current_directory() -> Result<(), String> {
        let options = parse(&TEST, &["--one", "file"])?;
        let expected = std::env::current_dir().ok().map(|path| path.join("file"));
        assert_eq!(options.path("--one").ok().flatten(), expected);
        Ok(())
    }

    #[test]
    fn everything_from_the_first_word_on_belongs_to_the_words() -> Result<(), String> {
        let options = parse(&WITH_WORDS, &["--one", "a", "KILL", "--id", "--one", "b"])?;
        assert_eq!(options.words().ok().as_deref(), Some("KILL --id --one b"));
        assert_eq!(options.text("--one").ok().flatten(), Some("a"));
        assert!(parse(&WITH_WORDS, &["--other", "KILL"]).is_err());
        Ok(())
    }
}
