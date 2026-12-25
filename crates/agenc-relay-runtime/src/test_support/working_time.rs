//! How long a future works, without the time that it waits.
#![forbid(unsafe_code)]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::sync::Arc;

/// The time that a future has worked so far.
#[derive(Clone, Default)]
pub(crate) struct WorkingTime(Arc<AtomicU64>);

impl WorkingTime {
    pub(crate) fn get(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::SeqCst))
    }

    /// Runs `future` and counts.
    pub(crate) fn of<F: Future>(&self, future: F) -> Measured<F> {
        Measured {
            future: Box::pin(future),
            time: self.clone(),
        }
    }
}

/// A future whose work is counted.
pub(crate) struct Measured<F> {
    future: Pin<Box<F>>,
    time: WorkingTime,
}

impl<F: Future> Future for Measured<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<F::Output> {
        let start = Instant::now();
        let outcome = self.future.as_mut().poll(context);
        let nanos = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.time.0.fetch_add(nanos, Ordering::SeqCst);
        outcome
    }
}
