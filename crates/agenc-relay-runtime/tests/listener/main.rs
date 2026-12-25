#![forbid(unsafe_code)]

//! Connections from the accept to the close: who is let in, what the relay and a client see of
//! each other, how a connection ends, and that it gives back everything it held.

mod administration;
mod clients;
mod closing;
mod limits;
mod opening;
mod public_certificate;
mod relays;
mod sockets;
mod support;
