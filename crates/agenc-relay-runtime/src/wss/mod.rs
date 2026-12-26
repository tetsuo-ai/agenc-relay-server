//! Connections with a WebSocket: the request at the beginning, and the frames afterwards. What
//! requests and frames look like is in `agenc-relay-client-wire`.

mod stream;
mod upgrade;

pub(crate) use stream::{WssBuffers, WssStream};
pub(crate) use upgrade::upgrade;
