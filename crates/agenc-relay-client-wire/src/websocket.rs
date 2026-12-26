//! The messages of a client that comes with a WebSocket (RFC 6455). Each of them is one line.

use std::error::Error;
use std::fmt;

use zeroize::{Zeroize as _, Zeroizing};

use crate::{FramedLine, FramingError, MAX_WEBSOCKET_MESSAGE_BYTES};

/// The longest payload of a control frame.
pub(crate) const MAX_CONTROL_BYTES: usize = 125;

/// The subprotocol that a client has chosen. The lines are UTF-8 in both.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebSocketSubprotocol {
    /// Lines come in text messages.
    TextIrcv3,
    /// Lines come in binary messages.
    BinaryIrcv3,
}

impl WebSocketSubprotocol {
    /// The opcode of a message with a line.
    #[must_use]
    pub const fn opcode(self) -> WebSocketOpcode {
        match self {
            Self::TextIrcv3 => WebSocketOpcode::Text,
            Self::BinaryIrcv3 => WebSocketOpcode::Binary,
        }
    }
}

/// What a frame is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebSocketOpcode {
    /// The next part of a message.
    Continuation,
    /// A text message or its first part.
    Text,
    /// A binary message or its first part.
    Binary,
    /// The end of the connection.
    Close,
    /// A question whether the other side is there.
    Ping,
    /// The answer to a ping.
    Pong,
}

/// One frame of a client.
pub struct ClientWebSocketFrame<'a> {
    /// Whether the message ends with this frame.
    pub fin: bool,
    /// What the frame is.
    pub opcode: WebSocketOpcode,
    /// The mask of the client.
    pub mask: [u8; 4],
    /// The payload, still masked.
    pub payload: &'a [u8],
}

impl ClientWebSocketFrame<'_> {
    fn unmasked(&self) -> impl Iterator<Item = u8> {
        let mask = self.mask.iter().cycle();
        self.payload
            .iter()
            .zip(mask)
            .map(|(byte, mask)| byte ^ mask)
    }
}

/// What a client says with a message or with a control frame.
#[derive(Eq, PartialEq)]
pub enum WebSocketEvent {
    /// A line, without a line end.
    Message(Zeroizing<String>),
    /// A ping. The pong has to have the same payload.
    Ping(Vec<u8>),
    /// A pong.
    Pong,
    /// The client ends the connection. The answer has the same payload.
    Close(Vec<u8>),
}

impl fmt::Debug for WebSocketEvent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Message(_) => "Message",
            Self::Ping(_) => "Ping",
            Self::Pong => "Pong",
            Self::Close(_) => "Close",
        };
        formatter
            .debug_tuple("WebSocketEvent")
            .field(&name)
            .finish()
    }
}

/// Why the relay closes a WebSocket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebSocketClose {
    /// A frame is wrong or out of turn, or a line has a character that no line can have.
    Protocol,
    /// A text is not UTF-8.
    InvalidUtf8,
    /// A message or its tags are too long.
    TooLarge,
    /// The system has no memory.
    Internal,
}

impl WebSocketClose {
    /// The code that the client gets.
    #[must_use]
    pub const fn code(self) -> u16 {
        match self {
            Self::Protocol => 1002,
            Self::InvalidUtf8 => 1007,
            Self::TooLarge => 1009,
            Self::Internal => 1011,
        }
    }
}

impl fmt::Display for WebSocketClose {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the WebSocket is closed with {}", self.code())
    }
}

impl Error for WebSocketClose {}

/// Puts the messages of one client together.
pub struct WebSocketWire {
    subprotocol: WebSocketSubprotocol,
    /// The parts of a message that have arrived.
    message: Vec<u8>,
    is_in_message: bool,
    is_closed: bool,
}

impl WebSocketWire {
    /// Reserves the memory for the longest message.
    pub fn new(subprotocol: WebSocketSubprotocol) -> Result<Self, WebSocketClose> {
        let mut message = Vec::new();
        message
            .try_reserve_exact(MAX_WEBSOCKET_MESSAGE_BYTES)
            .map_err(|_| WebSocketClose::Internal)?;
        Ok(Self {
            subprotocol,
            message,
            is_in_message: false,
            is_closed: false,
        })
    }

    /// Takes one frame, and says what the client means as soon as it is complete.
    ///
    /// # Errors
    ///
    /// Fails if the client breaks the rules, and for everything that follows the end.
    pub fn accept(
        &mut self,
        frame: ClientWebSocketFrame<'_>,
    ) -> Result<Option<WebSocketEvent>, WebSocketClose> {
        let event = if self.is_closed {
            Err(WebSocketClose::Protocol)
        } else {
            self.take(&frame)
        };
        if matches!(event, Err(_) | Ok(Some(WebSocketEvent::Close(_)))) {
            self.is_closed = true;
            self.clear();
        }
        event
    }

    fn take(
        &mut self,
        frame: &ClientWebSocketFrame<'_>,
    ) -> Result<Option<WebSocketEvent>, WebSocketClose> {
        let is_control = matches!(
            frame.opcode,
            WebSocketOpcode::Close | WebSocketOpcode::Ping | WebSocketOpcode::Pong
        );
        if is_control {
            return control_event(frame).map(Some);
        }
        let expected = if self.is_in_message {
            WebSocketOpcode::Continuation
        } else {
            self.subprotocol.opcode()
        };
        if frame.opcode != expected {
            return Err(WebSocketClose::Protocol);
        }
        if self.message.len() + frame.payload.len() > MAX_WEBSOCKET_MESSAGE_BYTES {
            return Err(WebSocketClose::TooLarge);
        }
        self.message.extend(frame.unmasked());
        self.is_in_message = !frame.fin;
        if self.is_in_message {
            return Ok(None);
        }
        let line = read_line(&self.message)?;
        self.clear();
        Ok(Some(WebSocketEvent::Message(line)))
    }

    fn clear(&mut self) {
        self.message.as_mut_slice().zeroize();
        self.message.clear();
    }
}

impl Drop for WebSocketWire {
    fn drop(&mut self) {
        self.clear();
    }
}

/// What a control frame says. It is always whole, and it can come between the parts of a message.
fn control_event(frame: &ClientWebSocketFrame<'_>) -> Result<WebSocketEvent, WebSocketClose> {
    if !frame.fin || frame.payload.len() > MAX_CONTROL_BYTES {
        return Err(WebSocketClose::Protocol);
    }
    let payload: Vec<u8> = frame.unmasked().collect();
    match frame.opcode {
        WebSocketOpcode::Ping => Ok(WebSocketEvent::Ping(payload)),
        WebSocketOpcode::Pong => Ok(WebSocketEvent::Pong),
        _ => check_close(&payload).map(|()| WebSocketEvent::Close(payload)),
    }
}

/// A close has no payload, or a code and a reason.
fn check_close(payload: &[u8]) -> Result<(), WebSocketClose> {
    if payload.is_empty() {
        return Ok(());
    }
    let (code, reason) = payload
        .split_first_chunk()
        .ok_or(WebSocketClose::Protocol)?;
    if !matches!(u16::from_be_bytes(*code), 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(WebSocketClose::Protocol);
    }
    match std::str::from_utf8(reason) {
        Ok(_) => Ok(()),
        Err(_) => Err(WebSocketClose::InvalidUtf8),
    }
}

fn read_line(message: &[u8]) -> Result<Zeroizing<String>, WebSocketClose> {
    let text = std::str::from_utf8(message).map_err(|_| WebSocketClose::InvalidUtf8)?;
    let framed = FramedLine::new(text).map_err(|error| match error {
        FramingError::LineTooLong | FramingError::ClientTagsTooLong => WebSocketClose::TooLarge,
        _ => WebSocketClose::Protocol,
    })?;
    let mut line = Zeroizing::new(String::new());
    line.try_reserve_exact(text.len())
        .map_err(|_| WebSocketClose::Internal)?;
    line.push_str(framed.as_str());
    Ok(line)
}
