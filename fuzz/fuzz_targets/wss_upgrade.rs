#![forbid(unsafe_code)]
#![no_main]

//! The request with which a WebSocket begins. It is read whole and cut off in the middle.

use agenc_relay_client_wire::websocket_transport::{
    HTTP_UPGRADE_BYTES, parse_upgrade, upgrade_response,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() > HTTP_UPGRADE_BYTES {
        return;
    }
    if let Ok(Some(request)) = parse_upgrade(data) {
        let response = upgrade_response(&[0; 20], request.subprotocol());
        assert!(response.ends_with("\r\n\r\n"));
    }
    let middle = data.len() / 2;
    if let Some(prefix) = data.get(..middle) {
        let _parsed = parse_upgrade(prefix);
    }
});
