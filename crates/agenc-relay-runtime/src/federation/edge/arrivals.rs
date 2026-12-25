//! What the link has brought and what waits for its turn.
//!
//! Events that have arrived together are stored together, and the clients see them when they are
//! stored. The result of a request comes behind the events of its change, and its client is
//! answered when these are stored. So a client sees everything in the order in which it happened.

use std::collections::VecDeque;

use agenc_relay_federation_wire::{AssembledObject, OperationDescriptor};

use super::events::{self, ReceivedEvent};
use super::request::EdgeCompletion;
use super::{EdgeFederation, Violation, answer};
use crate::federation::IngressCharge;
use crate::federation::link::INBOUND_QUEUE_ITEMS;
use crate::state_core::StateCoreContext;

/// Events and results in the order of their arrival.
#[derive(Default)]
pub(super) struct Arrivals {
    waiting: VecDeque<Arrival>,
}

pub(super) enum Arrival {
    Event(Box<ReceivedEvent>),
    Result(Box<ReceivedResult>),
}

/// A result as it has arrived. It is read when its turn comes.
pub(super) struct ReceivedResult {
    pub(super) descriptor: OperationDescriptor,
    pub(super) object: AssembledObject,
    _charge: Option<IngressCharge>,
}

impl ReceivedResult {
    pub(super) const fn new(
        descriptor: OperationDescriptor,
        object: AssembledObject,
        charge: Option<IngressCharge>,
    ) -> Self {
        Self {
            descriptor,
            object,
            _charge: charge,
        }
    }
}

impl Arrivals {
    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    pub(super) fn clear(&mut self) {
        self.waiting.clear();
    }

    pub(super) fn push(&mut self, arrival: Arrival) -> Result<(), Violation> {
        if self.waiting.len() >= INBOUND_QUEUE_ITEMS {
            return Err(Violation::Ceiling);
        }
        self.waiting.push_back(arrival);
        Ok(())
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Arrival> {
        self.waiting.iter()
    }

    pub(super) fn events(&self) -> impl Iterator<Item = &ReceivedEvent> {
        self.iter().filter_map(|arrival| match arrival {
            Arrival::Event(event) => Some(&**event),
            Arrival::Result(_) => None,
        })
    }

    /// Takes the first `count` of them.
    pub(super) fn drain(&mut self, count: usize) -> impl Iterator<Item = Arrival> {
        self.waiting.drain(..count.min(self.waiting.len()))
    }

    /// Takes the next event, unless a result is ahead of it.
    pub(super) fn take_event(&mut self) -> Option<Box<ReceivedEvent>> {
        match self.waiting.pop_front()? {
            Arrival::Event(event) => Some(event),
            result @ Arrival::Result(_) => {
                self.waiting.push_front(result);
                None
            }
        }
    }

    /// Takes the next result, unless an event is ahead of it.
    fn take_result(&mut self) -> Option<Box<ReceivedResult>> {
        match self.waiting.pop_front()? {
            Arrival::Result(result) => Some(result),
            event @ Arrival::Event(_) => {
                self.waiting.push_front(event);
                None
            }
        }
    }
}

/// Answers the client of a result at once, or when the events ahead of it are stored.
pub(super) fn receive_result(
    edge: &mut EdgeFederation,
    context: &StateCoreContext,
    result: ReceivedResult,
) -> Result<Vec<EdgeCompletion>, Violation> {
    if edge.commit.is_none() && edge.arrivals.is_empty() {
        return answer::complete(edge, context, &result);
    }
    edge.arrivals.push(Arrival::Result(Box::new(result)))?;
    Ok(Vec::new())
}

/// Takes up what waits, up to the next batch.
pub(super) fn take_up(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
) -> Vec<EdgeCompletion> {
    let mut completions = Vec::new();
    while edge.commit.is_none() && !context.is_storing() {
        let Some(result) = edge.arrivals.take_result() else {
            if let Err(violation) = events::store_next(edge, context) {
                let violation = edge.doubt_copy(violation);
                edge.fail_link(violation);
            }
            break;
        };
        match answer::complete(edge, context, &result) {
            Ok(more) => completions.extend(more),
            Err(violation) => {
                edge.fail_link(violation);
                break;
            }
        }
    }
    completions
}
