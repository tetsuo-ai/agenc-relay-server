//! The limits of what clients and the relay write to each other.

use agenc_relay_types::{
    CLIENT_PHYSICAL_LINE_BYTES, MAX_CHANNEL_NAME_BYTES, SERVER_PREFIX_NAME_BYTES,
};

/// The line of a classic IRC client with its CR LF. The lists of capabilities keep to it.
pub const MAX_TRADITIONAL_LINE_BYTES: usize = 512;
/// The longest line with its tags and its CR LF.
pub const MAX_PHYSICAL_LINE_BYTES: usize = CLIENT_PHYSICAL_LINE_BYTES as usize;
/// The longest line with its tags, but without its CR LF. The tags leave as much less for the rest.
pub const MAX_COMMAND_BYTES: usize = MAX_PHYSICAL_LINE_BYTES - 2;
/// The longest message of a WebSocket. It is a line without CR LF.
pub const MAX_WEBSOCKET_MESSAGE_BYTES: usize = MAX_COMMAND_BYTES;
/// The tags of a client, without their `@` and the space behind them.
pub const MAX_CLIENT_TAG_DATA_BYTES: usize = 4_094;
/// The tags of the relay itself, without the `@` and the space.
pub const MAX_SERVER_TAG_DATA_BYTES: usize = 4_094;
/// All tags of a line with the `@` and the space.
pub const MAX_COMBINED_TAG_SECTION_BYTES: usize = 8_191;
/// The parameters of a line, with the last one.
pub const MAX_PARAMETERS: usize = 15;
/// The client-only tags of a line.
pub const MAX_CLIENT_ONLY_TAGS: usize = 16;
/// The key of a client-only tag with its `+`.
pub const MAX_CLIENT_ONLY_KEY_BYTES: usize = 255;
/// The value of a client-only tag, without the escapes of the wire.
pub const MAX_CLIENT_ONLY_VALUE_BYTES: usize = 256;
/// The keys and values of all client-only tags of a line, without the escapes of the wire.
pub const MAX_CLIENT_ONLY_TOTAL_BYTES: usize = 1_024;
/// The value of the tags `label` and `batch`.
pub const MAX_CORRELATION_TAG_BYTES: usize = 64;

/// The password of `PASS` on a relay that wants no access token and ignores it.
pub const MAX_COMPATIBILITY_PASS_BYTES: usize = 256;
/// The reason of `QUIT`.
pub const MAX_QUIT_REASON_BYTES: usize = 256;
/// The token of `PING` and `PONG`.
pub const MAX_PING_PONG_BYTES: usize = 64;
/// The name of a channel with its `#`.
pub const MAX_CHANNEL_BYTES: usize = MAX_CHANNEL_NAME_BYTES;
/// A nickname.
pub const MAX_NICKNAME_BYTES: usize = 32;
/// The name of a relay.
pub const MAX_SERVER_NAME_BYTES: usize = SERVER_PREFIX_NAME_BYTES as usize;
/// The channels, and the keys, of one `JOIN`, `PART`, `NAMES` or `LIST`.
pub const MAX_CHANNEL_TARGETS: usize = 20;
/// The targets of one `PRIVMSG` or `NOTICE`.
pub const MAX_MESSAGE_TARGETS: usize = 4;
/// The members that one `KICK` names.
pub const MAX_KICK_TARGETS: usize = 4;
/// The changes of one `MODE`.
pub const MAX_MODE_CHANGES: usize = 6;
/// The shortest key of a channel.
pub const MIN_CHANNEL_KEY_BYTES: usize = 8;
/// The longest key of a channel.
pub const MAX_CHANNEL_KEY_BYTES: usize = 256;
/// The text of `PART`, `KICK` and `AWAY`.
pub const MAX_PART_KICK_AWAY_BYTES: usize = 256;
/// The text of `TOPIC`.
pub const MAX_TOPIC_BYTES: usize = 1_024;
/// The text of `PRIVMSG` and `NOTICE`.
pub const MAX_MESSAGE_BODY_BYTES: usize = 512;
/// The highest count of `WHOWAS`.
pub const MAX_WHOWAS_COUNT: u64 = 10;
/// The nicknames of one `ISON`.
pub const MAX_ISON_NICKNAMES: usize = 15;
/// The nicknames of one `USERHOST`.
pub const MAX_USERHOST_NICKNAMES: usize = 5;
/// The nicknames of one `MONITOR +` or `MONITOR -`.
pub const MAX_MONITOR_NICKNAMES: usize = 20;
/// The highest limit of `CHATHISTORY`.
pub const MAX_HISTORY_LIMIT: u64 = 100;

/// Whether others get the client-only tags of this command.
#[must_use]
pub fn relays_client_only_tags(command: &str) -> bool {
    matches!(command, "PRIVMSG" | "NOTICE" | "TAGMSG")
}
