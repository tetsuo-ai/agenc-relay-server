//! What can be wrong with a configuration, and the report about it.

use std::fmt;

/// Why a configuration or one of its files was refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum ConfigError {
    /// A file or directory cannot be used.
    File(FileFault),
    /// The line with this number is not TOML.
    Syntax(usize),
    /// The document does not have the expected tables.
    InvalidDocument,
    /// A value that has to be there is missing, or it has another type.
    MissingValue,
    /// A value has the wrong form or lies outside its range.
    InvalidValue,
    /// A table has a key that the relay does not know.
    UnknownKey,
    /// A value does not go together with the rest of the configuration. The text tells the
    /// operator what to do.
    Conflict(&'static str),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::File(fault) => return fault.fmt(formatter),
            Self::Syntax(line) => return write!(formatter, "line {line} is not valid TOML"),
            Self::InvalidDocument => "this is not TOML of the expected shape",
            Self::MissingValue => "a required value is missing or has the wrong type",
            Self::InvalidValue => "the value is malformed or out of range",
            Self::UnknownKey => {
                "there is a key here that arcd does not know; look for a spelling mistake"
            }
            Self::Conflict(instruction) => instruction,
        })
    }
}

impl std::error::Error for ConfigError {}

/// What is wrong with a file or directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum FileFault {
    /// It does not exist.
    Missing,
    /// The operating system does not let this account use it.
    Refused,
    /// The operating system could not use it. This is the number of its error.
    Failed(i32),
    /// It is a link, or neither a file nor a directory, or the one in place of the other.
    WrongKind,
    /// The file has a second name, through which others could reach it.
    SecondName,
    /// Its group or others can write to it.
    WritableByOthers,
    /// It does not have the mode that it needs.
    WrongMode(u32),
    /// It belongs to an account that this process does not trust.
    ForeignOwner,
    /// Only root can use it, but the relay runs under another account.
    OwnedByRoot,
    /// A directory above it is a link, or its group or others can write to it.
    OpenParent,
    /// Only its owner can enter a directory above it, and that is not the relay.
    ClosedParent,
    /// It does not have exactly this many bytes.
    WrongLength(usize),
    /// It has more than this many bytes.
    TooLong(u64),
    /// It has more than this many lines.
    TooManyLines(usize),
    /// The line with this number cannot be sent to a client.
    BadLine(usize),
    /// It has no content.
    Empty,
    /// It is not text in UTF-8.
    NotText,
    /// It does not hold what the relay wrote into it.
    Damaged,
    /// It is something else than a socket, in the place of one.
    NoSocket,
    /// It changed while it was read.
    Changed,
}

impl FileFault {
    /// What an error of the operating system says about a file.
    #[must_use]
    pub fn from_io(error: &std::io::Error) -> Self {
        use rustix::io::Errno;
        match Errno::from_io_error(error) {
            Some(Errno::NOENT | Errno::NOTDIR) => Self::Missing,
            // A link where none may be, and a pipe or a socket.
            Some(Errno::LOOP | Errno::NXIO) => Self::WrongKind,
            Some(Errno::ACCESS | Errno::PERM) => Self::Refused,
            other => Self::Failed(other.unwrap_or(Errno::INVAL).raw_os_error()),
        }
    }
}

impl fmt::Display for FileFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "the file or directory does not exist",
            Self::Refused => "the operating system does not let this account use it",
            Self::Failed(number) => {
                return std::io::Error::from_raw_os_error(*number).fmt(formatter);
            }
            Self::WrongKind => "a plain file or directory has to be there, not a link",
            Self::SecondName => "the file has a second name (a hard link); make a copy instead",
            Self::WritableByOthers => "its group or others can write to it (chmod go-w)",
            Self::WrongMode(mode) => {
                return write!(formatter, "its mode has to be {mode:04o} (chmod {mode:o})");
            }
            Self::ForeignOwner => "it belongs to another account",
            Self::OwnedByRoot => {
                "only root can use it, not the relay (chown it to the account of the relay)"
            }
            Self::OpenParent => {
                "a directory above it is a link, or its group or others can write to it \
                 (chmod go-w)"
            }
            Self::ClosedParent => {
                "the relay cannot enter a directory above it, only the owner of that one can \
                 (chmod go+x)"
            }
            Self::WrongLength(bytes) => {
                return write!(formatter, "it has to have exactly {bytes} bytes");
            }
            Self::TooLong(maximum) => {
                return write!(formatter, "it has more than {maximum} bytes");
            }
            Self::TooManyLines(maximum) => {
                return write!(formatter, "it has more than {maximum} lines");
            }
            Self::BadLine(line) => {
                return write!(
                    formatter,
                    "clients cannot get line {line}: it is not UTF-8 or has a control character"
                );
            }
            Self::Empty => "it is empty",
            Self::NotText => "it is not text in UTF-8",
            Self::Damaged => "its content is damaged; put back the copy that you have kept",
            Self::NoSocket => "something else is in the place of the socket; remove it",
            Self::Changed => "it changed while it was read; try again",
        })
    }
}

impl std::error::Error for FileFault {}

impl From<FileFault> for ConfigError {
    fn from(fault: FileFault) -> Self {
        Self::File(fault)
    }
}

/// The checks of a configuration in their order.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ValidationStage {
    /// The document has the right tables and keys.
    RootSchema,
    /// Each value has the right form and lies in its range.
    Scalars,
    /// The files and directories are there, and others cannot change them.
    PathsAndFileTypes,
    /// The keys can be read and belong together.
    KeyParsing,
    /// The node knows who it is, and its addresses and files agree with that.
    LocalIdentity,
    /// The listeners go together.
    ListenerUnion,
    /// The node, its peers and its operators go together.
    Topology,
    /// The limits agree with each other and with the memory.
    ResourceArithmetic,
}

/// The name of a setting, such as `listeners.endpoint[2].bind`. It never holds a value.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SchemaKey {
    table: &'static str,
    index: Option<u16>,
    field: &'static str,
}

impl SchemaKey {
    /// A setting of a table.
    #[must_use]
    pub const fn new(table: &'static str, field: &'static str) -> Self {
        Self {
            table,
            index: None,
            field,
        }
    }

    /// A setting of an element of an array.
    #[must_use]
    pub const fn indexed(table: &'static str, index: u16, field: &'static str) -> Self {
        Self {
            table,
            index: Some(index),
            field,
        }
    }

    /// The name of the table.
    #[must_use]
    pub const fn table(self) -> &'static str {
        self.table
    }

    /// The name of the setting in its table. It is empty if the whole table is meant.
    #[must_use]
    pub const fn field(self) -> &'static str {
        self.field
    }
}

impl fmt::Display for SchemaKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.table)?;
        if let Some(index) = self.index {
            write!(formatter, "[{index}]")?;
        }
        if !self.field.is_empty() {
            formatter.write_str(".")?;
            formatter.write_str(self.field)?;
        }
        Ok(())
    }
}

/// One mistake in a configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ConfigIssue {
    /// The check that has found it.
    pub stage: ValidationStage,
    /// The setting.
    pub key: SchemaKey,
    /// What is wrong with it.
    pub error: ConfigError,
}

impl ConfigIssue {
    /// The setting that is wrong. There is none if the whole file is.
    #[must_use]
    pub fn setting(&self) -> Option<SchemaKey> {
        (self.key != SchemaKey::new("", "")).then_some(self.key)
    }
}

impl fmt::Display for ConfigIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(setting) = self.setting() {
            write!(formatter, "{setting}: ")?;
        }
        self.error.fmt(formatter)
    }
}

/// A report names at most so many mistakes.
pub const MAX_REPORTED_ISSUES: usize = 100;

/// The mistakes in a configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigReport {
    issues: Vec<ConfigIssue>,
    truncated: bool,
}

impl ConfigReport {
    /// The mistakes in the order in which they were found.
    #[must_use]
    pub fn issues(&self) -> &[ConfigIssue] {
        &self.issues
    }

    /// Whether there are more mistakes than the report names.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl fmt::Display for ConfigReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (position, issue) in self.issues.iter().enumerate() {
            if position > 0 {
                formatter.write_str("; ")?;
            }
            write!(formatter, "{issue}")?;
        }
        if self.truncated {
            formatter.write_str("; and more")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigReport {}

/// Collects the mistakes that the checks find.
#[derive(Debug, Default)]
pub(crate) struct IssueSink {
    issues: Vec<ConfigIssue>,
    truncated: bool,
}

impl IssueSink {
    /// Notes a mistake, unless another check has found it already.
    pub(crate) fn push(&mut self, stage: ValidationStage, key: SchemaKey, error: ConfigError) {
        let is_known = |issue: &ConfigIssue| issue.key == key && issue.error == error;
        if self.issues.iter().any(is_known) {
            return;
        }
        if self.issues.len() >= MAX_REPORTED_ISSUES {
            self.truncated = true;
            return;
        }
        self.issues.push(ConfigIssue { stage, key, error });
    }

    /// Notes what is wrong with a setting, or returns its value.
    pub(crate) fn field<T>(&mut self, key: SchemaKey, result: Result<T, ConfigError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.push(stage_for(error), key, error);
                None
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.issues.is_empty()
    }

    pub(crate) fn into_report(self) -> ConfigReport {
        ConfigReport {
            issues: self.issues,
            truncated: self.truncated,
        }
    }

    pub(crate) fn into_result<T>(self, value: T) -> Result<T, ConfigReport> {
        if self.is_empty() {
            Ok(value)
        } else {
            Err(self.into_report())
        }
    }
}

/// The stage of an error that was found while the tables were read.
pub(crate) const fn stage_for(error: ConfigError) -> ValidationStage {
    match error {
        ConfigError::Syntax(_)
        | ConfigError::InvalidDocument
        | ConfigError::MissingValue
        | ConfigError::UnknownKey => ValidationStage::RootSchema,
        ConfigError::InvalidValue | ConfigError::Conflict(_) => ValidationStage::Scalars,
        ConfigError::File(_) => ValidationStage::PathsAndFileTypes,
    }
}
