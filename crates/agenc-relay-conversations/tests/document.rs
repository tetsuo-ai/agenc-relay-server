#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The table of the limits in the document says the same as the constants.

use agenc_relay_conversations::limits::*;

const DOCUMENT: &str = include_str!("../../../docs/encrypted-conversations.md");
const CONSTANTS: &str = include_str!("../src/limits.rs");

/// What the document says about a constant, its name, its value and the unit.
macro_rules! limits {
    ($($limit:literal: $constant:ident $unit:literal,)*) => {
        [$(($limit, stringify!($constant), grouped(&$constant.to_string()), $unit)),*]
    };
}

/// The rows of the table in section 11.5, without its two header rows.
fn documented() -> Vec<(String, String)> {
    let (_, section) = DOCUMENT.split_once("\n### 11.5 Limits\n").unwrap();
    let rows = section.lines().skip_while(|line| !line.starts_with('|'));
    let rows = rows.take_while(|line| line.starts_with('|')).skip(2);
    rows.map(|row| {
        let cells: Vec<_> = row.trim_matches('|').split('|').map(str::trim).collect();
        let [limit, value] = cells[..] else {
            panic!("not two cells: {row}");
        };
        (limit.to_owned(), value.to_owned())
    })
    .collect()
}

/// A number as the document writes it: 1,024.
fn grouped(digits: &str) -> String {
    let mut text = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

#[test]
fn the_document_has_the_limits_of_the_code() {
    let limits = limits! {
        "Object on a client connection": MAX_OBJECT_BYTES "bytes",
        "Request of a session without a device": MAX_GUEST_REQUEST_BYTES "bytes",
        "Call or notice between two relays (section 12)": MAX_LINK_OBJECT_BYTES "bytes",
        "Data in one line": LINE_BYTES "bytes",
        "Entry in a notice": MAX_NOTICE_ENTRY_BYTES "bytes",
        "Object that is downloaded in parts": MAX_DOWNLOAD_BYTES "bytes",
        "Part of a download": DOWNLOAD_PART_BYTES "bytes",
        "Accounts in a request, channels in an answer": MAX_LISTED "",
        "Nickname, label of an account": MAX_NAME_BYTES "bytes",
        "Reason of `invalid`": MAX_REASON_BYTES "bytes",
        "Unanswered requests of a connection": MAX_UNANSWERED_REQUESTS "",
        "Wait for the next line of an object": UNFINISHED_OBJECT_SECONDS "seconds",
        "Devices of an account": MAX_ACCOUNT_DEVICES "",
        "Name of a device": MAX_DEVICE_NAME_BYTES "bytes",
        "Roster": MAX_ROSTER_BYTES "bytes",
        "Number of a roster ahead of the server's clock": ROSTER_LEAD_MILLIS "milliseconds",
        "Challenge of a device login": LOGIN_CHALLENGE_SECONDS "seconds",
        "Link": LINK_SECONDS "seconds",
        "Open links of a server": MAX_OPEN_LINKS "",
        "Devices in a conversation": MAX_CONVERSATION_DEVICES "",
        "Participants of a channel": MAX_PARTICIPANTS "",
        "Bans of a channel": MAX_BANNED "",
        "Name of a channel, with the `#`": MAX_CHANNEL_NAME_BYTES "bytes",
        "Topic of a channel": MAX_TOPIC_BYTES "bytes",
        "Conversations of an account, without replaced ones": MAX_ACCOUNT_CONVERSATIONS "",
        "Accounts remembered from replaced conversations": MAX_EARLIER_ACCOUNTS "",
        "Devices that a client adds with one commit": MAX_ADDED_DEVICES "",
        "Ratchet tree": MAX_TREE_BYTES "bytes",
        "Key package": MAX_KEY_PACKAGE_BYTES "bytes",
        "One-time key packages of a device": MAX_ONE_TIME_PACKAGES "",
        "Lifetime of a key package": KEY_PACKAGE_SECONDS "seconds",
        "Claims of one-time key packages of an account in an hour": ONE_TIME_CLAIMS_PER_HOUR "",
        "Body of a message": MAX_BODY_BYTES "bytes",
        "Encrypted message": MAX_MESSAGE_BYTES "bytes",
        "Step in the length of a ciphertext": PADDING_BYTES "bytes",
        "Heads of an epoch that a client keeps": MAX_HEADS "",
        "Lost messages of a device in a row that a client skips": MAX_LOST_MESSAGES "",
        "Budget of an account": ACCOUNT_UNITS "units",
        "Budget of an account, refill in a second": ACCOUNT_UNITS_PER_SECOND "units",
        "Budget of a session without an account": GUEST_UNITS "units",
        "Budget of a session without an account, refill in a second": GUEST_UNITS_PER_SECOND "unit",
        "Commits of a member at once": MEMBER_COMMITS "",
        "Time until a member may commit once more": MEMBER_COMMIT_SECONDS "seconds",
        "Bytes read from a session in a second": SESSION_BYTES_PER_SECOND "bytes",
        "Bytes read from a session at once": SESSION_BURST_BYTES "bytes",
    };

    // Whoever adds a constant adds a row.
    let constants = CONSTANTS.lines().filter_map(|line| {
        let (name, _) = line.strip_prefix("pub const ")?.split_once(':')?;
        Some(name)
    });
    let names = limits.each_ref().map(|(_, name, ..)| *name);
    assert_eq!(constants.collect::<Vec<_>>(), names);

    let expected = limits.map(|(limit, _, number, unit)| {
        let value = format!("{number} {unit}");
        (limit.to_owned(), value.trim_end().to_owned())
    });
    assert_eq!(documented(), expected);
}
