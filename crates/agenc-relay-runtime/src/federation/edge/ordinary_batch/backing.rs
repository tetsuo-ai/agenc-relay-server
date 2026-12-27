//! Asks for the memory that a batch of events needs, before anything of it is made.

use super::super::EdgeFederation;
use super::{MAX_RECIPIENTS, Refused};
use crate::RuntimeError;
use crate::budget::MemoryPermit;
use crate::state_core::StateCoreContext;
use crate::state_core::fanout::MAX_FANOUT_FRAMES;

/// How often the bytes of an event may exist at the same time: as typed
/// values and map keys, in the rows it changes and in their encoded copies.
const REPRESENTATIONS: usize = 256;
const EVENT_OVERHEAD: usize = 2_048;
/// The strings, tags and temporary copies of one line for clients.
const FRAME_BACKING: usize = 32_768;
const RECIPIENT_BACKING: usize = 64;

/// Reserves what the next `count` events need. What they do not concern costs nothing.
pub(super) fn reserve(
    edge: &EdgeFederation,
    context: &StateCoreContext,
    count: usize,
) -> Result<MemoryPermit, Refused> {
    let clients = context.sessions().len();
    let recipients = total(count, clients)?.min(sum(MAX_RECIPIENTS, clients)?);
    let parts = [
        total(input_bytes(edge, count)?, REPRESENTATIONS)?,
        total(count, EVENT_OVERHEAD)?,
        total(recipients.min(MAX_FANOUT_FRAMES), FRAME_BACKING)?,
        total(recipients, RECIPIENT_BACKING)?,
    ];
    let bytes = parts.into_iter().try_fold(0, sum)?;
    Ok(context.reserve_output_backing(bytes)?)
}

fn input_bytes(edge: &EdgeFederation, count: usize) -> Result<usize, RuntimeError> {
    let mut events = edge.arrivals.events().take(count);
    events.try_fold(0, |bytes, event| sum(bytes, event.encoded_bytes))
}

fn sum(left: usize, right: usize) -> Result<usize, RuntimeError> {
    left.checked_add(right).ok_or(RuntimeError::Overflow)
}

fn total(count: usize, each: usize) -> Result<usize, RuntimeError> {
    count.checked_mul(each).ok_or(RuntimeError::Overflow)
}
