#![forbid(unsafe_code)]

//! The `ERROR` line of a client that is closed because too much waits for it or
//! from it.
//!
//! This happens to a client that reads too slowly, that holds the most when
//! memory runs out, or that sends a request for which there is no memory. It
//! loses all lines that still wait for it and only gets this one. Every
//! connection is given the line when it is opened, and all share it. So it
//! takes no memory to close one of them, when there may be none.

use agenc_relay_client_wire::WireMessage;

use crate::budget::{MemoryBudget, allocation_charge};
use crate::connection::sink::{ClientSink, SharedClientFrame};
use crate::sync::Arc;

/// What the client reads.
const TOO_MUCH_WAITS: &str = "Closing connection: too much data is waiting";

/// The line that all share. It is written when the first connection opens.
#[derive(Default)]
pub(crate) struct CloseNotice {
    frame: Option<SharedClientFrame>,
}

impl CloseNotice {
    /// Gives the line to `sink`. If there is no memory to write it, this client
    /// will get none, and the next connection that opens tries again.
    pub(crate) fn arm(&mut self, sink: &dyn ClientSink, prefix: &str, budget: &MemoryBudget) {
        if self.frame.is_none() {
            self.frame = render(prefix, budget);
        }
        if let Some(frame) = &self.frame {
            sink.arm_slow_consumer_notice(Arc::clone(frame));
        }
    }
}

fn render(prefix: &str, budget: &MemoryBudget) -> Option<SharedClientFrame> {
    let message = WireMessage::new(prefix, "ERROR", &[], Some(TOO_MUCH_WAITS)).ok()?;
    let measured = message.measure().ok()?;
    let memory = budget.try_acquire(allocation_charge(measured.bytes()));
    let line = measured.encode(&mut memory.ok()?).ok()?;
    Some(Arc::new(line))
}
