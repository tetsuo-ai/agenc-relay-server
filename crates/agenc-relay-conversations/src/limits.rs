//! The limits of section 11.5 and the other fixed numbers of the protocol.
//!
//! Limits on the size of a value are checked wherever the value is encoded or decoded. Limits on
//! what is stored, on time and on rates are for the relay and the client to keep.

/// Longest object on a client connection: a request, an answer or a notice.
pub const MAX_OBJECT_BYTES: usize = 655_360;
/// Longest request of a session without a device.
pub const MAX_GUEST_REQUEST_BYTES: usize = 16_384;
/// Longest object on the link between two relays.
pub const MAX_LINK_OBJECT_BYTES: usize = MAX_OBJECT_BYTES + 65_536;
/// Bytes of an object that one line carries. Only the last line may carry fewer.
pub const LINE_BYTES: usize = 6_144;
/// Longest log entry that a notice carries. Longer ones are only announced.
pub const MAX_NOTICE_ENTRY_BYTES: usize = 32_768;
/// Longest object that is downloaded in parts.
pub const MAX_DOWNLOAD_BYTES: usize = MAX_OBJECT_BYTES + MAX_TREE_BYTES;
/// Length of every part of a download except the last.
pub const DOWNLOAD_PART_BYTES: usize = 262_144;
/// Accounts that one request names, and channels that one answer lists.
pub const MAX_LISTED: usize = 100;
/// Longest nickname, and longest label of an account, in bytes.
pub const MAX_NAME_BYTES: usize = 32;
/// Longest reason of [`Failure::Invalid`](crate::service::Failure::Invalid) in bytes.
pub const MAX_REASON_BYTES: usize = 255;

/// Requests that a connection may have without an answer.
pub const MAX_UNANSWERED_REQUESTS: u32 = 8;
/// Seconds after which an unfinished object of which no line arrives ends the connection.
pub const UNFINISHED_OBJECT_SECONDS: u64 = 60;

/// Devices of one account.
pub const MAX_ACCOUNT_DEVICES: usize = 16;
/// Longest name of a device in bytes.
pub const MAX_DEVICE_NAME_BYTES: usize = 32;
/// Length of the longest roster: 16 devices with names of 32 bytes.
pub const MAX_ROSTER_BYTES: usize = 7_105;
/// Milliseconds by which the number of a new roster may be ahead of the relay's clock.
pub const ROSTER_LEAD_MILLIS: u64 = 60_000;
/// Seconds for which a challenge of a device login is valid.
pub const LOGIN_CHALLENGE_SECONDS: u64 = 60;
/// Seconds for which a relay keeps a link.
pub const LINK_SECONDS: u64 = 15 * 60;
/// Links that one server keeps open.
pub const MAX_OPEN_LINKS: usize = 1_024;

/// Devices in one conversation.
pub const MAX_CONVERSATION_DEVICES: usize = 256;
/// Participants that the policy of a channel names.
pub const MAX_PARTICIPANTS: usize = 256;
/// Accounts that the policy of a channel bans.
pub const MAX_BANNED: usize = 256;
/// Longest name of a channel in bytes, with the `#`.
pub const MAX_CHANNEL_NAME_BYTES: usize = 64;
/// Longest topic of a channel in bytes.
pub const MAX_TOPIC_BYTES: usize = 390;
/// Conversations in which one account takes part. Replaced ones do not count.
pub const MAX_ACCOUNT_CONVERSATIONS: usize = 1_024;
/// Accounts that a relay remembers because they took part in a conversation that was replaced.
pub const MAX_EARLIER_ACCOUNTS: usize = 1_024;
/// Devices that one commit adds. A commit with this many always fits into one request.
pub const MAX_ADDED_DEVICES: usize = 16;
/// Length that no ratchet tree of 256 devices reaches: 4 MiB.
pub const MAX_TREE_BYTES: usize = 4 << 20;

/// Longest key package in bytes.
pub const MAX_KEY_PACKAGE_BYTES: usize = 16_384;
/// One-time key packages that the relay keeps for one device.
pub const MAX_ONE_TIME_PACKAGES: usize = 32;
/// Seconds for which a key package is valid at most: 84 days.
pub const KEY_PACKAGE_SECONDS: u64 = 84 * 24 * 60 * 60;
/// Claims for one account within an hour that get one-time key packages. Further ones get
/// last-resort key packages.
pub const ONE_TIME_CLAIMS_PER_HOUR: usize = 32;

/// Longest text of a message in bytes.
pub const MAX_BODY_BYTES: usize = 16_384;
/// Longest encrypted message in bytes.
pub const MAX_MESSAGE_BYTES: usize = 20_480;
/// The ciphertext of a message has a multiple of this many bytes.
pub const PADDING_BYTES: usize = 256;
/// Heads of the running hash that a client keeps.
pub const MAX_HEADS: usize = 1_024;
/// Messages of a device in a row that a client skips because they never reached the log.
pub const MAX_LOST_MESSAGES: u32 = 1_000;

/// Units that an account can spend at once.
/// [`Request::units`](crate::service::Request::units) says what a request costs.
pub const ACCOUNT_UNITS: usize = 600;
/// Units that an account gets back every second.
pub const ACCOUNT_UNITS_PER_SECOND: usize = 20;
/// Units that a session without an account can spend at once.
pub const GUEST_UNITS: usize = 30;
/// Units that a session without an account gets back every second.
pub const GUEST_UNITS_PER_SECOND: usize = 1;
/// Accepted commits of an account that is not an admin, at once in one channel.
pub const MEMBER_COMMITS: usize = 10;
/// Seconds after which such an account may commit once more.
pub const MEMBER_COMMIT_SECONDS: u64 = 30;
/// Bytes that a relay reads from a session every second.
pub const SESSION_BYTES_PER_SECOND: usize = 262_144;
/// Bytes that a relay reads from a session at once: 2 MiB.
pub const SESSION_BURST_BYTES: usize = 2 << 20;
