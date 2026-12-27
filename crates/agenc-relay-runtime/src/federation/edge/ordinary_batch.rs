//! Several events that are stored in one batch.

mod backing;
mod prepare;

use super::arrivals::{Arrival, ReceivedResult};
use super::echo::{self, HeldLine};
use super::events::EndedSession;
use super::{EdgeCompletion, EdgeFederation, Violation, answer, outgoing};
use crate::RuntimeError;
use crate::budget::MemoryPermit;
use crate::state_core::{StateCoreContext, edge_checkpoint::CheckpointRefused};
use agenc_relay_types::EventId;

/// A batch ends with the event that brings it to this many recipients. The
/// others wait for the next batch, and other work has its turn in between.
const MAX_RECIPIENTS: usize = 16_384;

pub(super) struct Pending {
    /// The last event of the batch.
    pub(super) cursor: (u64, EventId),
    following: Vec<Following>,
    held: Vec<HeldLine>,
    /// The memory for the rows and lines of the batch. It is given back when they are stored.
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
    /// The batch may have only so many events. What follows them has to wait until they are stored.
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
            CheckpointRefused::Resource | CheckpointRefused::Busy => Self::Resource,
            CheckpointRefused::Invalid => Self::Protocol(Violation::Consistency),
        }
    }
}

/// Stores as many of the waiting events as possible, and the results between them. If there is not
/// enough memory for all, it tries half of them. Returns `false` if only the first event is left to
/// be stored, which then goes its own way. Until a batch is open, nothing is taken from the queue.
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
            Err(Refused::Protocol(violation)) => return Err(violation),
        }
    }
    Ok(false)
}

/// The events are stored. Only now do the clients and the coordinator hear of them.
pub(super) fn committed(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    pending: Pending,
) -> Vec<EdgeCompletion> {
    edge.replica.keep();
    echo::keep(edge, pending.held);
    edge.cursor = Some(pending.cursor);
    outgoing::acknowledge(edge);
    let mut completions = Vec::new();
    for following in pending.following {
        match following {
            Following::Ended(ended) => completions.push(EdgeCompletion::from(ended)),
            Following::Result(result) => match answer::complete(edge, context, &result) {
                Ok(more) => completions.extend(more),
                Err(violation) => edge.fail_link(violation),
            },
        }
    }
    completions
}
