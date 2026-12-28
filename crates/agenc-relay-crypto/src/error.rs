//! What can go wrong with cryptographic work. An error tells nothing about a secret.

use std::error::Error;
use std::fmt;

/// Why a cryptographic function has no result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoError {
    /// The operating system gives no random numbers.
    EntropyUnavailable,
    /// Something does not have the right length or form.
    InvalidEncoding,
    /// A signature or a sealed text is not genuine.
    AuthenticationFailed,
    /// Something is longer than the protocol allows.
    LimitExceeded,
    /// A length or a number is too large for its type.
    Overflow,
    /// There is not enough memory.
    AllocationFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::EntropyUnavailable => "operating-system entropy is unavailable",
            Self::InvalidEncoding => "cryptographic encoding is invalid",
            Self::AuthenticationFailed => "cryptographic authentication failed",
            Self::LimitExceeded => "cryptographic input exceeds its protocol limit",
            Self::Overflow => "cryptographic length calculation overflowed",
            Self::AllocationFailed => "there is not enough memory for cryptographic work",
        };
        formatter.write_str(message)
    }
}

impl Error for CryptoError {}

/// Why a job has no result, or why there are no workers.
#[cfg(feature = "server")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CryptoWorkerError {
    /// Too many jobs of this class wait already.
    QueueFull,
    /// The job was cancelled before a worker began with it.
    CancelledBeforeStart,
    /// The worker has ended without a result.
    ShuttingDown,
    /// The configuration may not have this number of workers or jobs.
    InvalidConfiguration,
    /// The operating system gives no thread for a worker.
    WorkerSpawnFailed,
}

#[cfg(feature = "server")]
impl fmt::Display for CryptoWorkerError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::QueueFull => "cryptographic worker queue is full",
            Self::CancelledBeforeStart => "cryptographic job was cancelled before execution",
            Self::ShuttingDown => "cryptographic worker has ended",
            Self::InvalidConfiguration => "cryptographic worker configuration is invalid",
            Self::WorkerSpawnFailed => "cryptographic worker thread could not be created",
        };
        formatter.write_str(message)
    }
}

#[cfg(feature = "server")]
impl Error for CryptoWorkerError {}
