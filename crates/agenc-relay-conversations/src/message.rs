//! What a message says, how it is named, and whether everybody sees the same messages (section 9).

use std::collections::VecDeque;
use std::fmt;

use agenc_relay_types::MessageId;
use tls_codec::{TlsDeserialize, TlsSerialize, TlsSize};
use zeroize::Zeroizing;

use crate::encoding::{Encoded, Text, Version};
use crate::hash::{first_half, hash};
use crate::limits::{MAX_BODY_BYTES, MAX_HEADS};

/// What a message is.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
#[repr(u8)]
pub enum ContentKind {
    /// A chat message.
    Text = 1,
    /// A statement about the sender, like the `/me` of chat programs.
    Action = 2,
}

/// The plaintext of a message.
///
/// It does not say who wrote it: the sender is the device whose leaf encrypted the message.
#[derive(Clone, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Content {
    version: Version<1>,
    /// The sender's clock in Unix milliseconds.
    pub sent_at: u64,
    /// The messages of the epoch that the sender had processed.
    pub seen: Seen,
    /// What the message is.
    pub kind: ContentKind,
    /// The text, 1 to 16,384 bytes.
    #[tls_codec(with = "Text::<1, MAX_BODY_BYTES>")]
    pub body: Zeroizing<String>,
}

impl Encoded for Content {
    const MAX_BYTES: usize = 50 + MAX_BODY_BYTES;
}

impl Content {
    /// The content of a new message.
    #[must_use]
    pub fn new(sent_at: u64, seen: Seen, kind: ContentKind, body: String) -> Self {
        Self {
            version: Version,
            sent_at,
            seen,
            kind,
            body: Zeroizing::new(body),
        }
    }
}

impl fmt::Debug for Content {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Content")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// The hash of a message as it stands in the log. A sender recognizes its own message by it.
#[must_use]
pub fn message_hash(message: &[u8]) -> [u8; 32] {
    hash("message", &[message])
}

/// The name of the message with this hash.
#[must_use]
pub fn message_id(message_hash: &[u8; 32]) -> MessageId {
    MessageId::from_bytes(first_half(message_hash))
}

/// How many messages of an epoch a device has processed, and the running hash over them.
#[derive(Clone, Copy, Debug, Eq, PartialEq, TlsDeserialize, TlsSerialize, TlsSize)]
pub struct Seen {
    /// The number of messages.
    pub count: u32,
    /// The running hash.
    pub head: [u8; 32],
}

/// The running hash over the messages of one epoch (section 9.3).
///
/// For each message of the log, a device first [compares](Self::compare) what the message says
/// with its own history and then [adds](Self::push) the message. All messages count, also its own
/// and those that it cannot read, or two honest devices would differ.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct History {
    newest: Seen,
    /// The heads before the newest one, the oldest first.
    older: VecDeque<[u8; 32]>,
}

impl History {
    /// The history of an epoch without messages. The authenticator comes from
    /// [`MlsGroup::epoch_authenticator`](openmls::group::MlsGroup::epoch_authenticator).
    #[must_use]
    pub fn new(epoch_authenticator: &[u8]) -> Self {
        Self {
            newest: Seen {
                count: 0,
                head: hash("epoch", &[epoch_authenticator]),
            },
            older: VecDeque::new(),
        }
    }

    /// Continues a stored history from what [`newest`](Self::newest) returned at first and after
    /// each message. The values have to be in order and without gaps. Those before the last 1,024
    /// are not needed.
    #[must_use]
    pub fn restore(stored: impl IntoIterator<Item = Seen>) -> Option<Self> {
        let mut stored = stored.into_iter();
        let mut history = Self {
            newest: stored.next()?,
            older: VecDeque::new(),
        };
        for next in stored {
            if history.newest.count.checked_add(1) != Some(next.count) {
                return None;
            }
            history.advance(next);
        }
        Some(history)
    }

    /// What the device puts into its next message, and what it stores after each message.
    #[must_use]
    pub const fn newest(&self) -> Seen {
        self.newest
    }

    /// Adds the next message of the log.
    pub fn push(&mut self, message_hash: &[u8; 32]) {
        self.advance(Seen {
            count: self.newest.count.saturating_add(1),
            head: hash("chain", &[&self.newest.head, message_hash]),
        });
    }

    fn advance(&mut self, next: Seen) {
        self.older.push_back(self.newest.head);
        if self.older.len() == MAX_HEADS {
            self.older.pop_front();
        }
        self.newest = next;
    }

    /// Compares what the sender of the next message has seen with the messages of this device.
    #[must_use]
    pub fn compare(&self, seen: &Seen) -> Comparison {
        let Some(behind) = self.newest.count.checked_sub(seen.count) else {
            return Comparison::Different;
        };
        let head = match usize::try_from(behind) {
            Ok(0) => Some(&self.newest.head),
            Ok(behind) => self
                .older
                .len()
                .checked_sub(behind)
                .and_then(|index| self.older.get(index)),
            Err(_) => None,
        };
        match head {
            Some(head) if *head == seen.head => Comparison::Same,
            Some(_) => Comparison::Different,
            None => Comparison::Unknown,
        }
    }
}

/// Whether a sender and this device have seen the same messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Comparison {
    /// They have.
    Same,
    /// The relay has shown them different messages, or the sender is lying. The client shows a
    /// warning that names the sender.
    Different,
    /// The sender was more than 1,023 messages behind. This is not a reason for a warning.
    Unknown,
}
