//! Events that are stored together, with one receipt for all of them.

mod backing;
mod prepare;

use super::arrivals::{Arrival, ReceivedResult};
use super::events::EndedSession;
use super::{EdgeCompletion, EdgeFederation, Violation, answer, outgoing};
use crate::RuntimeError;
use crate::budget::MemoryPermit;
use crate::federation::LinkId;
use crate::state_core::{StateCoreContext, edge_checkpoint::CheckpointRefused};
use agenc_relay_types::EventId;

/// A batch ends with the event that brings it to this many recipients. The
/// others wait for the next batch, and other work has its turn in between.
const MAX_RECIPIENTS: usize = 16_384;

pub(super) struct Pending {
    pub(super) staged_after: u64,
    link: LinkId,
    /// The last event of the batch.
    cursor: (u64, EventId),
    pub(super) events: usize,
    following: Vec<Following>,
    // Covers new preparation containers and rows until their shared receipt.
    _backing: MemoryPermit,
}

/// What the router hears when the events are stored, in the order of their arrival.
enum Following {
    Ended(EndedSession),
    Result(Box<ReceivedResult>),
}

impl Following {
    fn of(context: &StateCoreContext, arrival: Arrival) -> Option<Self> {
        match arrival {
            Arrival::Event(event) => EndedSession::of(context, &event.projected).map(Self::Ended),
            Arrival::Result(result) => Some(Self::Result(result)),
        }
    }
}

pub(super) enum Refused {
    Resource,
    Busy,
    /// The answer to a client comes before what the event after so many others
    /// shows it, and answers follow the batch.
    EndsBefore(usize),
    Protocol(Violation),
}

impl From<RuntimeError> for Refused {
    fn from(error: RuntimeError) -> Self {
        match error {
            RuntimeError::MemoryExhausted | RuntimeError::LimitExceeded => Self::Resource,
            _ => Self::Protocol(Violation::Consistency),
        }
    }
}

impl From<Violation> for Refused {
    fn from(error: Violation) -> Self {
        Self::Protocol(error)
    }
}

impl From<CheckpointRefused> for Refused {
    fn from(error: CheckpointRefused) -> Self {
        match error {
            CheckpointRefused::Resource => Self::Resource,
            CheckpointRefused::Busy => Self::Busy,
            CheckpointRefused::Invalid => Self::Protocol(Violation::Consistency),
        }
    }
}

/// Tries only a contiguous prefix; one remaining event keeps its
/// original admission and slow-consumer policy. No prefix is consumed on refusal.
/// Results between the events go with the batch.
pub(super) fn try_stage(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
) -> Result<bool, Violation> {
    let mut count = edge.arrivals.events().count();
    while count > 1 {
        match prepare::stage(edge, context, count) {
            Ok(()) => return Ok(true),
            Err(Refused::Resource) => count /= 2,
            Err(Refused::EndsBefore(events)) => count = events,
            Err(Refused::Busy) => return Ok(true),
            Err(Refused::Protocol(violation)) => return Err(violation),
        }
    }
    Ok(false)
}

/// Receipt ownership precedes every client completion or acknowledgment.
pub(super) fn committed(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    pending: &Pending,
) -> Vec<EdgeCompletion> {
    edge.replica.keep();
    if pending.staged_after.checked_add(1) != Some(context.head().storage_commit_sequence) {
        edge.fail_link(Violation::Consistency);
        return Vec::new();
    }
    edge.cursor = Some(pending.cursor);
    edge.counters.events_applied = edge
        .counters
        .events_applied
        .saturating_add(u64::try_from(pending.events).unwrap_or(u64::MAX));
    if edge.link_is(pending.link) {
        outgoing::acknowledge(edge);
    }
    let mut completions = Vec::new();
    for following in &pending.following {
        match following {
            Following::Ended(ended) => completions.push(EdgeCompletion::from(*ended)),
            Following::Result(result) => match answer::complete(edge, context, result) {
                Ok(more) => completions.extend(more),
                Err(violation) => {
                    edge.fail_link(violation);
                    break;
                }
            },
        }
    }
    // A replacement link deferred its resume while this receipt owned the replica.
    if !edge.link_is(pending.link) && edge.live.is_some() {
        edge.begin_link_sync();
    }
    completions
}
