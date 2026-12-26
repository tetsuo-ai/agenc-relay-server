//! What can go wrong with the storage.

use std::error::Error;
use std::fmt;
use std::io;

/// Why the storage has not done something. A change that is refused with one of these has stored
/// nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StorageError {
    /// Something is not written as the relay writes it. In the database file that means damage.
    InvalidEncoding,
    /// The version of a format, or the number of a table, a schema or a kind of row is unknown.
    UnsupportedVersion,
    /// A limit would be exceeded.
    LimitExceeded,
    /// A size or a number would be too large to be counted.
    Overflow,
    /// There is not enough memory.
    AllocationFailed,
    /// A seal or a signature does not fit: the bytes were changed, or the key is another one.
    AuthenticationFailed,
    /// Rows contradict each other, or a change was made for another state than the present one.
    StaleState,
    /// The queue of the storage owner has no room, or another backup is on its way.
    QueueFull,
    /// The storage owner has ended, or the operating system gives no random numbers.
    Unavailable,
    /// The operating system did not start the thread of the storage owner.
    NoThread,
    /// A file or a directory cannot be used.
    FilesystemRejected(FilesystemCause),
    /// Another process uses the database.
    WriterLocked,
    /// The database could not do it, for example because the disk reported an error.
    DatabaseRejected,
    /// The last process that wrote to the database was interrupted before it closed it. Whoever
    /// opens it to write repairs it first; it cannot be opened only to read.
    DatabaseNotClosed,
    /// The directory does not hold the unfinished restore that the command names, or it holds one
    /// and the command wants to start a new one.
    ResumeMismatch,
    /// The files would grow by more than one operation may add.
    GrowthRefused,
}

impl fmt::Display for StorageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidEncoding => "storage encoding is invalid",
            Self::UnsupportedVersion => "storage version is unsupported",
            Self::LimitExceeded => "storage input exceeds its limit",
            Self::Overflow => "storage arithmetic overflowed",
            Self::AllocationFailed => "there is not enough memory for the storage",
            Self::AuthenticationFailed => "storage authentication failed",
            Self::StaleState => "storage state is stale or inconsistent",
            Self::QueueFull => "storage queue is full",
            Self::Unavailable => "storage owner is unavailable",
            Self::NoThread => "the operating system did not start the thread of the storage",
            Self::FilesystemRejected(cause) => {
                return write!(formatter, "a file of the storage cannot be used: {cause}");
            }
            Self::WriterLocked => "storage writer is already locked",
            Self::DatabaseRejected => "database rejected the operation",
            Self::DatabaseNotClosed => "database was not closed",
            Self::ResumeMismatch => "the named restore cannot be resumed",
            Self::GrowthRefused => "one operation would make the database grow too much",
        })
    }
}

impl Error for StorageError {}

/// Why a file or a directory cannot be used. It names no path and quotes nothing of the operating
/// system, so a log and an answer may show it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilesystemCause {
    /// A file or a directory is missing.
    MissingState,
    /// Owner or permissions do not fit, or the file system is read-only.
    PermissionRejected,
    /// The disk has too little room above the reserve, or a quota is used up.
    InsufficientCapacity,
    /// The relay does not support this file system.
    Unsupported,
    /// The disk reported an error.
    IoFailure,
    /// A path leads over a symbolic link, or to something of another kind than expected.
    UnsafePath,
    /// The operating system refused an access for another reason.
    Unknown,
}

impl FilesystemCause {
    /// All causes.
    pub const ALL: [Self; 7] = [
        Self::MissingState,
        Self::PermissionRejected,
        Self::InsufficientCapacity,
        Self::Unsupported,
        Self::IoFailure,
        Self::UnsafePath,
        Self::Unknown,
    ];

    /// Returns the name of the cause for logs.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MissingState => "missing_state",
            Self::PermissionRejected => "permission_rejected",
            Self::InsufficientCapacity => "insufficient_capacity",
            Self::Unsupported => "unsupported",
            Self::IoFailure => "io_failure",
            Self::UnsafePath => "unsafe_path",
            Self::Unknown => "unknown",
        }
    }

    /// Finds the cause of an error that the operating system or the standard library reports.
    #[must_use]
    pub fn from_io(error: &io::Error) -> Self {
        use rustix::io::Errno;
        let Some(number) = error.raw_os_error() else {
            return match error.kind() {
                io::ErrorKind::NotFound => Self::MissingState,
                io::ErrorKind::PermissionDenied => Self::PermissionRejected,
                io::ErrorKind::UnexpectedEof => Self::IoFailure,
                _ => Self::Unknown,
            };
        };
        match Errno::from_raw_os_error(number) {
            Errno::NOENT => Self::MissingState,
            Errno::ACCESS | Errno::PERM | Errno::ROFS => Self::PermissionRejected,
            Errno::NOSPC | Errno::DQUOT | Errno::FBIG => Self::InsufficientCapacity,
            Errno::IO | Errno::STALE => Self::IoFailure,
            Errno::LOOP
            | Errno::NOTDIR
            | Errno::ISDIR
            | Errno::XDEV
            | Errno::EXIST
            | Errno::NAMETOOLONG
            | Errno::INVAL
            | Errno::TXTBSY => Self::UnsafePath,
            _ => Self::Unknown,
        }
    }
}

impl fmt::Display for FilesystemCause {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// Keeps nothing of an error of the operating system but its cause.
pub(crate) fn filesystem_rejected(error: impl Into<io::Error>) -> StorageError {
    StorageError::FilesystemRejected(FilesystemCause::from_io(&error.into()))
}

impl From<agenc_relay_crypto::CryptoError> for StorageError {
    fn from(error: agenc_relay_crypto::CryptoError) -> Self {
        use agenc_relay_crypto::CryptoError;
        match error {
            CryptoError::AuthenticationFailed => Self::AuthenticationFailed,
            CryptoError::LimitExceeded => Self::LimitExceeded,
            CryptoError::Overflow => Self::Overflow,
            CryptoError::AllocationFailed => Self::AllocationFailed,
            CryptoError::EntropyUnavailable => Self::Unavailable,
            CryptoError::InvalidEncoding => Self::InvalidEncoding,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_an_error_of_the_operating_system_only_the_cause_is_told() {
        for (number, cause) in [
            (2, FilesystemCause::MissingState),
            (13, FilesystemCause::PermissionRejected),
            (28, FilesystemCause::InsufficientCapacity),
            (5, FilesystemCause::IoFailure),
            (17, FilesystemCause::UnsafePath),
            (40, FilesystemCause::UnsafePath),
            (4, FilesystemCause::Unknown),
        ] {
            let error = io::Error::from_raw_os_error(number);
            assert_eq!(FilesystemCause::from_io(&error), cause, "{error}");
        }
        let error = io::Error::new(io::ErrorKind::PermissionDenied, "/var/lib/arcd/state");
        assert_eq!(
            filesystem_rejected(error).to_string(),
            "a file of the storage cannot be used: permission_rejected"
        );
    }
}
