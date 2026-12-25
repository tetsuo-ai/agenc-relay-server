//! Limits how many bytes a session sends in a time.

use std::time::Duration;

use agenc_relay_conversations::limits::{SESSION_BURST_BYTES, SESSION_BYTES_PER_SECOND};
use tokio::time::Instant;

/// How long an empty bucket takes until it is full.
const BURST_TIME: Duration = time_for(SESSION_BURST_BYTES);

/// How long the bucket takes to get this many bytes back.
const fn time_for(bytes: usize) -> Duration {
    Duration::from_nanos(bytes as u64 * 1_000_000_000 / SESSION_BYTES_PER_SECOND as u64)
}

/// A bucket of bytes that refills at a fixed rate.
///
/// What is read is taken out of it, even if this is more than it has. Then the relay reads on when
/// the bucket is no longer overdrawn.
pub(super) struct Pacing {
    full_at: Instant,
}

impl Pacing {
    /// Starts with a full bucket.
    pub(super) fn new() -> Self {
        Self {
            full_at: Instant::now(),
        }
    }

    /// Takes out what was read.
    pub(super) fn charge(&mut self, bytes: usize) {
        self.full_at = self.full_at.max(Instant::now()) + time_for(bytes);
    }

    /// Waits until the bucket is no longer overdrawn.
    pub(super) async fn ready(&self) {
        let empty_for = self.full_at.saturating_duration_since(Instant::now());
        let wait = empty_for.saturating_sub(BURST_TIME);
        if !wait.is_zero() {
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How long the relay waits before it reads on.
    async fn wait(pacing: &Pacing) -> Duration {
        let started = Instant::now();
        pacing.ready().await;
        started.elapsed()
    }

    #[tokio::test(start_paused = true)]
    async fn two_mebibytes_pass_at_once_and_then_256_kibibytes_per_second() {
        let mut pacing = Pacing::new();
        for _ in 0..256 {
            pacing.charge(8_192);
            assert_eq!(wait(&pacing).await, Duration::ZERO);
        }
        for _ in 0..4 {
            pacing.charge(262_144);
            assert_eq!(wait(&pacing).await, Duration::from_secs(1));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_bucket_refills_while_nothing_arrives_and_never_beyond_its_size() {
        let mut pacing = Pacing::new();
        pacing.charge(2_097_152);
        tokio::time::advance(Duration::from_secs(2)).await;
        pacing.charge(524_288);
        assert_eq!(wait(&pacing).await, Duration::ZERO);
        tokio::time::advance(Duration::from_secs(3_600)).await;
        pacing.charge(2_097_152);
        assert_eq!(wait(&pacing).await, Duration::ZERO);
        pacing.charge(262_144);
        assert_eq!(wait(&pacing).await, Duration::from_secs(1));
    }
}
