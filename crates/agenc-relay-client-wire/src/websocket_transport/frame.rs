//! The headers of WebSocket frames.

use crate::websocket::MAX_CONTROL_BYTES;
use crate::{ClientWebSocketFrame, MAX_WEBSOCKET_MESSAGE_BYTES, WebSocketClose, WebSocketOpcode};

/// The header of a frame that a client sends.
#[derive(Clone, Copy, Debug)]
pub struct ClientFrameHeader {
    fin: bool,
    opcode: WebSocketOpcode,
    mask: [u8; 4],
    payload_bytes: usize,
    header_bytes: usize,
}

impl ClientFrameHeader {
    /// The bytes of the header with the mask.
    #[must_use]
    pub const fn header_bytes(self) -> usize {
        self.header_bytes
    }

    /// The bytes that follow the header. They are never more than the longest message has.
    #[must_use]
    pub const fn payload_bytes(self) -> usize {
        self.payload_bytes
    }

    /// The frame with its payload, which is still masked.
    pub fn frame(self, payload: &[u8]) -> Result<ClientWebSocketFrame<'_>, WebSocketClose> {
        if payload.len() != self.payload_bytes {
            return Err(WebSocketClose::Protocol);
        }
        Ok(ClientWebSocketFrame {
            fin: self.fin,
            opcode: self.opcode,
            mask: self.mask,
            payload,
        })
    }
}

/// Reads the header at the beginning of `input`, or `None` if more bytes are needed.
pub fn decode_client_header(input: &[u8]) -> Result<Option<ClientFrameHeader>, WebSocketClose> {
    let Some(&[first, second]) = input.first_chunk() else {
        return Ok(None);
    };
    // No extension is agreed on, so the reserved bits mean nothing. Every frame of a client is masked.
    if first & 0x70 != 0 || second & 0x80 == 0 {
        return Err(WebSocketClose::Protocol);
    }
    let fin = first & 0x80 != 0;
    let opcode = match first & 0x0f {
        0 => WebSocketOpcode::Continuation,
        1 => WebSocketOpcode::Text,
        2 => WebSocketOpcode::Binary,
        8 => WebSocketOpcode::Close,
        9 => WebSocketOpcode::Ping,
        10 => WebSocketOpcode::Pong,
        _ => return Err(WebSocketClose::Protocol),
    };
    let code = second & 0x7f;
    if first & 0x08 != 0 && (!fin || usize::from(code) > MAX_CONTROL_BYTES) {
        return Err(WebSocketClose::Protocol);
    }
    let Some((length, mask_offset)) = payload_length(input, code)? else {
        return Ok(None);
    };
    let payload_bytes = usize::try_from(length)
        .ok()
        .filter(|bytes| *bytes <= MAX_WEBSOCKET_MESSAGE_BYTES)
        .ok_or(WebSocketClose::TooLarge)?;
    let mask = input.get(mask_offset..).and_then(<[u8]>::first_chunk);
    Ok(mask.map(|mask| ClientFrameHeader {
        fin,
        opcode,
        mask: *mask,
        payload_bytes,
        header_bytes: mask_offset + mask.len(),
    }))
}

/// The length of the payload and where the mask begins, or `None` if more bytes are needed. The
/// client has to write the length in the shortest way.
fn payload_length(input: &[u8], code: u8) -> Result<Option<(u64, usize)>, WebSocketClose> {
    let rest = input.get(2..).unwrap_or_default();
    let (length, least, mask_offset) = match code {
        126 => match rest.first_chunk() {
            Some(bytes) => (u64::from(u16::from_be_bytes(*bytes)), 126, 4),
            None => return Ok(None),
        },
        127 => match rest.first_chunk() {
            Some(bytes) => (u64::from_be_bytes(*bytes), 65_536, 10),
            None => return Ok(None),
        },
        length => (u64::from(length), 0, 2),
    };
    if length < least || length > i64::MAX as u64 {
        return Err(WebSocketClose::Protocol);
    }
    Ok(Some((length, mask_offset)))
}

/// The header of a frame that the relay sends, and how many bytes of it count. `None` means that
/// there is no such frame.
#[must_use]
pub fn server_frame_header(opcode: WebSocketOpcode, payload: usize) -> Option<([u8; 4], usize)> {
    let (code, longest) = match opcode {
        WebSocketOpcode::Text => (1, MAX_WEBSOCKET_MESSAGE_BYTES),
        WebSocketOpcode::Binary => (2, MAX_WEBSOCKET_MESSAGE_BYTES),
        WebSocketOpcode::Close => (8, MAX_CONTROL_BYTES),
        WebSocketOpcode::Ping => (9, MAX_CONTROL_BYTES),
        WebSocketOpcode::Pong => (10, MAX_CONTROL_BYTES),
        WebSocketOpcode::Continuation => return None,
    };
    if payload > longest {
        return None;
    }
    let first = 0x80 | code;
    match u8::try_from(payload) {
        Ok(short) if short < 126 => Some(([first, short, 0, 0], 2)),
        _ => {
            let [high, low] = u16::try_from(payload).ok()?.to_be_bytes();
            Some(([first, 126, high, low], 4))
        }
    }
}

/// The bytes that the next header has, as far as `input` tells.
#[must_use]
pub fn client_header_bytes(input: &[u8]) -> usize {
    match input.get(1).map(|byte| byte & 0x7f) {
        None => 2,
        Some(126) => 8,
        Some(127) => 14,
        Some(_) => 6,
    }
}
