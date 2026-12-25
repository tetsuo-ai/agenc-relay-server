//! What can be wrong with a configuration, and the ordered report about it.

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
    /// A required value was absent or had the wrong TOML type.
    MissingValue,
    /// A value is malformed or outside its range.
    InvalidValue,
    /// A table or array element carried a key outside the closed schema.
    UnknownKey,
    /// A checked arithmetic step overflowed.
    Overflow,
    /// A value does not go together with the rest of the configuration. The text tells the
    /// operator what to do.
    Conflict(&'static str),
    /// A host control, permission, or process hardening step failed.
    HostControl,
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
            Self::Overflow => "configuration arithmetic overflowed",
            Self::Conflict(instruction) => instruction,
            Self::HostControl => "host control unavailable",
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
            _ => Self::Refused,
        }
    }
}

impl fmt::Display for FileFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Missing => "the file or directory does not exist",
            Self::Refused => "the operating system does not let this account use it",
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

/// The ordered startup validation stages.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ValidationStage {
    /// Root document and closed table shape.
    RootSchema,
    /// Canonical scalar syntax and table-local ranges.
    Scalars,
    /// Path existence, file types, and directory permissions.
    PathsAndFileTypes,
    /// Secret and public key parsing.
    KeyParsing,
    /// Local identity consistency.
    LocalIdentity,
    /// Listener union constraints.
    ListenerUnion,
    /// Role and peer topology.
    Topology,
    /// Resource arithmetic.
    ResourceArithmetic,
}

impl ValidationStage {
    /// Returns whether a failure at this stage stops validation before any secret,
    /// database, socket, or network connection is opened.
    #[must_use]
    pub const fn is_structural(self) -> bool {
        matches!(self, Self::RootSchema | Self::Scalars)
    }

    /// Returns the fixed lowercase stage label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RootSchema => "root-schema",
            Self::Scalars => "scalars",
            Self::PathsAndFileTypes => "paths-and-file-types",
            Self::KeyParsing => "key-parsing",
            Self::LocalIdentity => "local-identity",
            Self::ListenerUnion => "listener-union",
            Self::Topology => "topology",
            Self::ResourceArithmetic => "resource-arithmetic",
        }
    }
}

/// A static dotted schema path naming the key an issue is about.
///
/// The key never carries an operator-supplied value, so a report is safe to print.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SchemaKey {
    table: &'static str,
    index: Option<u16>,
    field: &'static str,
}

impl SchemaKey {
    /// Names one key of one table.
    #[must_use]
    pub const fn new(table: &'static str, field: &'static str) -> Self {
        Self {
            table,
            index: None,
            field,
        }
    }

    /// Names one key of one array element.
    #[must_use]
    pub const fn indexed(table: &'static str, index: u16, field: &'static str) -> Self {
        Self {
            table,
            index: Some(index),
            field,
        }
    }

    /// Returns the owning table path.
    #[must_use]
    pub const fn table(self) -> &'static str {
        self.table
    }

    /// Returns the array element index when the key belongs to an array element.
    #[must_use]
    pub const fn index(self) -> Option<u16> {
        self.index
    }

    /// Returns the field name, or an empty string for a whole-table issue.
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

/// One safe configuration issue: stage, static key, and closed error.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ConfigIssue {
    /// The validation stage that found the issue.
    pub stage: ValidationStage,
    /// The static schema key the issue is about.
    pub key: SchemaKey,
    /// The closed error class.
    pub error: ConfigError,
}

impl fmt::Display for ConfigIssue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: {}: {}",
            self.stage.as_str(),
            self.key,
            self.error
        )
    }
}

/// Maximum issues one report accumulates.
pub const MAX_REPORTED_ISSUES: usize = 100;

/// The complete ordered set of safe issues from one validation run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConfigReport {
    issues: Vec<ConfigIssue>,
    truncated: bool,
}

impl ConfigReport {
    /// Borrows the issues in discovery order.
    #[must_use]
    pub fn issues(&self) -> &[ConfigIssue] {
        &self.issues
    }

    /// Returns whether more issues existed than the report retains.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Returns the error of the first issue.
    #[must_use]
    pub fn first_error(&self) -> ConfigError {
        self.issues
            .first()
            .map_or(ConfigError::InvalidDocument, |issue| issue.error)
    }

    /// Returns whether any issue belongs to a structural stage.
    #[must_use]
    pub fn has_structural_issue(&self) -> bool {
        self.issues.iter().any(|issue| issue.stage.is_structural())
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
            formatter.write_str("; further issues omitted")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigReport {}

/// Bounded issue accumulator shared by every validation stage.
#[derive(Debug, Default)]
pub(crate) struct IssueSink {
    issues: Vec<ConfigIssue>,
    truncated: bool,
}

impl IssueSink {
    pub(crate) fn push(&mut self, stage: ValidationStage, key: SchemaKey, error: ConfigError) {
        if self.issues.len() >= MAX_REPORTED_ISSUES {
            self.truncated = true;
            return;
        }
        self.issues.push(ConfigIssue { stage, key, error });
    }

    /// Records a failed field result and returns the success value otherwise.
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

    pub(crate) fn has_structural_issue(&self) -> bool {
        self.issues.iter().any(|issue| issue.stage.is_structural())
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
        ConfigError::InvalidValue | ConfigError::Overflow | ConfigError::Conflict(_) => {
            ValidationStage::Scalars
        }
        ConfigError::File(_) | ConfigError::HostControl => ValidationStage::PathsAndFileTypes,
    }
}
