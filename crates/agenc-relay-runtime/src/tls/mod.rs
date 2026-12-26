//! How many TLS handshakes the relay does at a time, and how long it waits for the other side of a
//! connection. TLS itself is in `agenc-relay-transport`.

use std::time::Duration;

use agenc_relay_transport::CLOSE_NOTIFY_GRACE;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::RuntimeError;
use crate::cancel::CancellationToken;
use crate::sync::{Arc, Mutex, lock};

/// How long a TLS handshake may take.
pub const ACCEPT_TO_TLS_DEADLINE: Duration = Duration::from_secs(10);
/// How long the other side may take nothing of what is written to it.
pub const WRITE_STALL_BUDGET: Duration = Duration::from_secs(30);
/// The most TLS handshakes at a time.
pub const MAX_HANDSHAKES_IN_PROGRESS: usize = 16_384;
/// How much is read at a time only to be dropped.
const DROPPED_CHUNK_BYTES: usize = 4_096;

/// The places for TLS handshakes, which all listeners share. A listener takes one before it accepts
/// a connection.
#[derive(Clone)]
pub struct HandshakeLimiter {
    semaphore: Arc<Semaphore>,
    capacity: usize,
    /// Whoever takes a place holds this.
    taking: Arc<Mutex<()>>,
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
            taking: Arc::default(),
        })
    }

    /// How many places there are.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// How many are in use.
    #[must_use]
    pub fn in_use(&self) -> usize {
        self.capacity - self.semaphore.available_permits()
    }

    /// Takes a place if fewer than `limit` are in use. There is never one too many, not even for a
    /// moment, in which another listener would drop the connection that it has just accepted.
    #[must_use]
    pub fn take(&self, limit: usize) -> Option<OwnedSemaphorePermit> {
        let _alone = lock(&self.taking);
        if self.in_use() >= limit {
            return None;
        }
        Arc::clone(&self.semaphore).try_acquire_owned().ok()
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

/// Ends a stream in the same way. In what is left of the time it reads on, until the other side
/// ends the stream too or `token` is cancelled.
pub(crate) async fn close_and_drop_the_rest<S>(stream: &mut S, token: &CancellationToken)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let deadline = Instant::now() + CLOSE_NOTIFY_GRACE;
    close_with_notice(stream).await;
    let mut buffer = Zeroizing::new(vec![0_u8; DROPPED_CHUNK_BYTES]);
    tokio::select! {
        () = token.cancelled() => {}
        _ = tokio::time::timeout_at(deadline, drop_the_rest(stream, &mut buffer)) => {}
    }
}

/// Reads what the other side still sends and drops it. A socket that is closed with something
/// unread can lose the last lines that were sent.
pub(crate) async fn drop_the_rest<S: AsyncRead + Unpin>(stream: &mut S, buffer: &mut [u8]) {
    while stream.read(buffer).await.is_ok_and(|read| read > 0) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_place_is_taken_until_the_handshake_ends() -> Result<(), RuntimeError> {
        for capacity in [0, MAX_HANDSHAKES_IN_PROGRESS + 1] {
            let refused = HandshakeLimiter::new(capacity).err();
            assert_eq!(refused, Some(RuntimeError::InvalidValue));
        }
        let limiter = HandshakeLimiter::new(2)?;
        assert_eq!((limiter.capacity(), limiter.in_use()), (2, 0));
        let held = limiter.take(1);
        assert_eq!((held.is_some(), limiter.in_use()), (true, 1));
        assert!(limiter.take(1).is_none());
        let other = limiter.take(9);
        assert_eq!((other.is_some(), limiter.in_use()), (true, 2));
        assert!(limiter.take(9).is_none(), "there are no more than two");
        drop((held, other));
        assert_eq!(limiter.in_use(), 0);
        assert!(limiter.take(1).is_some());
        Ok(())
    }

    /// Not even for a moment, however many listeners want the last place.
    #[test]
    fn there_are_never_more_handshakes_than_there_may_be() -> Result<(), RuntimeError> {
        let limiter = HandshakeLimiter::new(16)?;
        let _held = limiter.take(2);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    for _ in 0..50_000 {
                        drop(limiter.take(2));
                    }
                });
            }
            for _ in 0..50_000 {
                assert!(limiter.in_use() <= 2);
            }
        });
        Ok(())
    }
}
