#![forbid(unsafe_code)]

//! Bounded client framing, parsing, and rendering.
//!
//! The wire behaviour here is independent of the transport. Socket ownership
//! and network listeners belong to the runtime.
//!
//! The server-to-client direction a client reads is decoded by
//! [`ServerStreamFramer`], [`parse_server_tags`] and [`parse_server_message`];
//! the daemon itself never runs them. A decoding error of
//! [`parse_server_tags`] or [`parse_server_message`] concerns that line only:
//! the framer's stream stays in sync, and only a [`ServerStreamFramer`]
//! failure ends the stream.

mod answer;
mod capability;
mod framing;
mod limits;
mod message;
mod payload;
mod registration;
mod registration_command;
mod render;
mod sasl;
mod server_framing;
mod server_message;
mod server_tags;
mod tags;
mod text;
mod unreadable;
mod websocket;

pub use answer::{Answer, MAX_SEMANTIC_REPLIES};
pub use framing::{FrameProgress, FramedLine, FramingError, RefusedLine, StreamFramer};
pub use limits::*;
pub use message::{MessageParseError, ParsedMessage, parse_message};
pub use payload::{InvalidPayload, PAYLOAD_CHUNK_CHARACTERS, PayloadJoiner, split_payload};
pub use registration::{
    AccessTokenPolicy, ConnectionEnd, KEEPALIVE_IDLE_MILLIS, KEEPALIVE_PONG_MILLIS,
    REGISTRATION_TIMEOUT_MILLIS, RegisteredCommandHandoff, RegisteredCommandKind,
    RegistrationAction, RegistrationError, RegistrationEvent, RegistrationOutcome,
    RegistrationPhase, RegistrationState, SecretBytes, is_last_line,
};
pub use registration_command::{
    AccountControlCommand, ChannelControlCommand, ChatHistoryCommand, LocalInformationCommand,
    MonitorCommand, POST_REGISTRATION_COMMANDS, PostRegistrationCommand,
    PostRegistrationCommandKind, RegistrationCapCommand, RegistrationCommand,
    RegistrationGrammarError, listed_nicknames, parse_registration_command,
    validate_post_registration_command,
};
pub use render::{
    MAX_USER_MASK_BYTES, MeasuredMessage, OutputBudget, RenderError, RenderedMessage, ReplyKind,
    SafeReplyContext, SafeReplyDescription, StandardReplies, VISIBLE_CLOAK_HOST_BYTES,
    VISIBLE_CLOAK_USER_BYTES, VisibleCloak, WireMessage, isupport_messages, numeric_reply,
    standard_reply, user_mask,
};
pub use sasl::{LOGIN_ATTEMPTS, LoginAnswer, MAX_LOGIN_MESSAGE_BYTES, SaslAction, SaslNumeric};
pub use server_framing::{ServerFramedLine, ServerFramingError, ServerStreamFramer};
pub use server_message::{
    FORBIDDEN_NUMERICS, ServerCommand, ServerMessage, ServerMessageError, ServerParams,
    ServerPrefix, ServerUserPrefix, parse_server_message,
};
pub use server_tags::{
    ServerTag, ServerTagError, ServerTagIter, ServerTags, parse_server_tags,
    unescape_server_tag_value, validate_batch_reference,
};
pub use tags::{
    MessageTag, MessageTagRef, MessageTagSource, ParsedTagIter, ParsedTags, TagError,
    parse_client_tags, render_tags,
};

pub use capability::{
    CapError, CapLine, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState,
    split_capability_lines,
};
pub use text::{CanonicalBase64Url, TextCarrierError, parse_u64_decimal};
pub use unreadable::read_line;
pub use websocket::{
    ClientWebSocketFrame, WebSocketClose, WebSocketEvent, WebSocketMessage, WebSocketOpcode,
    WebSocketSubprotocol, WebSocketWire,
};

pub mod websocket_transport;
