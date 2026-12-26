//! What a WebSocket has around its messages: the HTTP request at the beginning, and the headers of
//! the frames.

mod frame;
mod upgrade;

pub use frame::{
    ClientFrameHeader, client_header_bytes, decode_client_header, server_frame_header,
};
pub use upgrade::{
    HTTP_UPGRADE_BYTES, UpgradeError, UpgradeRequest, parse_upgrade, upgrade_response,
};
