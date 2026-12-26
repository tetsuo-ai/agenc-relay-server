//! How many TLS handshakes the relay does at a time, and how long it waits for the other side of a
//! connection. TLS itself is in `agenc-relay-transport`.

use std::time::Duration;

use agenc_relay_transport::CLOSE_NOTIFY_GRACE;
use tokio::io::{AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::RuntimeError;
use crate::sync::Arc;

/// How long a TLS handshake may take.
pub const ACCEPT_TO_TLS_DEADLINE: Duration = Duration::from_secs(10);
/// How long the other side may take nothing of what is written to it.
pub const WRITE_STALL_BUDGET: Duration = Duration::from_secs(30);
/// The most TLS handshakes at a time.
pub const MAX_HANDSHAKES_IN_PROGRESS: usize = 16_384;

/// The places for TLS handshakes, which all listeners share. A listener takes one before it accepts
/// a connection.
#[derive(Clone)]
pub struct HandshakeLimiter {
    semaphore: Arc<Semaphore>,
    capacity: usize,
}

impl HandshakeLimiter {
    /// Makes 1 to [`MAX_HANDSHAKES_IN_PROGRESS`] places.
    pub fn new(capacity: usize) -> Result<Self, RuntimeError> {
        if capacity == 0 || capacity > MAX_HANDSHAKES_IN_PROGRESS {
            return Err(RuntimeError::InvalidValue);
        }
        Ok(Self {
            semaphore: Arc::new(Semaphore::new(capacity)),
            capacity,
        })
    }

    /// How many places there are.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// How many are free.
    #[must_use]
    pub fn available(&self) -> usize {
        self.semaphore.available_permits()
    }

    /// Waits for a free place.
    pub async fn acquire(&self) -> Result<OwnedSemaphorePermit, RuntimeError> {
        Arc::clone(&self.semaphore)
            .acquire_owned()
            .await
            .map_err(|_| RuntimeError::Cancelled)
    }
}

/// Ends a stream and says so, for which the other side has a short time. The TLS library of a
/// client takes an end without a word for an attack.
pub(crate) async fn close_with_notice<S: AsyncWrite + Unpin>(stream: &mut S) {
    let close = async {
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;
    };
    let _ = tokio::time::timeout(CLOSE_NOTIFY_GRACE, close).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_place_is_taken_until_the_handshake_ends() -> Result<(), RuntimeError> {
        for capacity in [0, MAX_HANDSHAKES_IN_PROGRESS + 1] {
            let refused = HandshakeLimiter::new(capacity).err();
            assert_eq!(refused, Some(RuntimeError::InvalidValue));
        }
        let limiter = HandshakeLimiter::new(1)?;
        let held = limiter.acquire().await?;
        assert_eq!((limiter.capacity(), limiter.available()), (1, 0));
        let mut next = std::pin::pin!(limiter.acquire());
        let first = tokio::time::timeout(Duration::from_millis(1), &mut next).await;
        assert!(first.is_err(), "it waits");
        drop(held);
        let held = next.await?;
        assert_eq!(limiter.available(), 0);
        drop(held);
        assert_eq!(limiter.available(), 1);
        Ok(())
    }
}
