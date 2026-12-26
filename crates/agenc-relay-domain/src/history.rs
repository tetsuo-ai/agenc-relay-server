//! Which messages of a channel a `CHATHISTORY` returns. Only their order, their IDs and their times
//! count here, not their texts.

use std::cmp::Ordering;

use agenc_relay_types::MessageId;

/// The most messages that one query returns.
pub const MAX_HISTORY_RESULTS: u16 = 100;

/// A point in the history of a channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryReference {
    /// The place of this message. Its ID says nothing about the order.
    Message(MessageId),
    /// A time in milliseconds since 1970, to compare with the arrival of the messages.
    Timestamp(u64),
}

/// Which messages a query is for. Only `Around` returns what lies at a reference itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistorySelector {
    /// The newest messages, with a reference only those after it.
    Latest(Option<HistoryReference>),
    /// The nearest messages before the reference.
    Before(HistoryReference),
    /// The nearest messages after the reference.
    After(HistoryReference),
    /// The message at the reference and the nearest on both sides.
    Around(HistoryReference),
    /// The messages between the two references, beginning next to the first.
    Between(HistoryReference, HistoryReference),
}

/// A selector and the number of messages that it may return.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryQuery {
    selector: HistorySelector,
    limit: u16,
}

impl HistoryQuery {
    /// The limit is a number from 1 to [`MAX_HISTORY_RESULTS`].
    pub const fn new(selector: HistorySelector, limit: u16) -> Result<Self, HistoryError> {
        if limit == 0 || limit > MAX_HISTORY_RESULTS {
            return Err(HistoryError::InvalidLimit);
        }
        Ok(Self { selector, limit })
    }

    /// Which messages the query is for.
    #[must_use]
    pub const fn selector(self) -> HistorySelector {
        self.selector
    }

    /// How many messages it returns at most.
    #[must_use]
    pub const fn limit(self) -> u16 {
        self.limit
    }
}

/// Where a message stands in the history of its channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryPosition {
    channel_sequence: u64,
    message_id: MessageId,
    received_unix_milliseconds: u64,
}

impl HistoryPosition {
    /// A stored message has a number and a time. Neither of them is zero.
    pub const fn new(
        channel_sequence: u64,
        message_id: MessageId,
        received_unix_milliseconds: u64,
    ) -> Result<Self, HistoryError> {
        if channel_sequence == 0 || received_unix_milliseconds == 0 {
            return Err(HistoryError::InvalidPosition);
        }
        Ok(Self {
            channel_sequence,
            message_id,
            received_unix_milliseconds,
        })
    }

    /// The number of the message in its channel.
    #[must_use]
    pub const fn channel_sequence(self) -> u64 {
        self.channel_sequence
    }

    /// The ID of the message.
    #[must_use]
    pub const fn message_id(self) -> MessageId {
        self.message_id
    }

    /// When the message arrived.
    #[must_use]
    pub const fn received_unix_milliseconds(self) -> u64 {
        self.received_unix_milliseconds
    }

    fn compare(self, other: Self) -> Ordering {
        (self.channel_sequence, self.message_id.as_bytes())
            .cmp(&(other.channel_sequence, other.message_id.as_bytes()))
    }
}

/// The messages that a query returns, from the oldest to the newest. There may be none.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistorySelection(Vec<HistoryPosition>);

impl HistorySelection {
    /// The query is carried out and finds nothing.
    #[must_use]
    pub const fn empty() -> Self {
        Self(Vec::new())
    }

    /// Takes a selection over from another relay.
    pub fn new(positions: Vec<HistoryPosition>) -> Result<Self, HistoryError> {
        if positions.len() > usize::from(MAX_HISTORY_RESULTS) {
            return Err(HistoryError::InvalidLimit);
        }
        validate_positions(&positions)?;
        Ok(Self(positions))
    }

    /// The places of the messages.
    #[must_use]
    pub fn positions(&self) -> &[HistoryPosition] {
        &self.0
    }
}

/// Why a query cannot be made or returns nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HistoryError {
    /// Fewer than one or more than 100 messages.
    InvalidLimit,
    /// The number or the time of a message is zero.
    InvalidPosition,
    /// The messages are not in the order in which they arrived.
    InvalidOrder,
    /// The channel has no message with this ID.
    UnknownReference,
    /// There is no memory for the result.
    AllocationFailed,
}

impl std::fmt::Display for HistoryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::InvalidLimit => "a query of history returns 1 to 100 messages",
            Self::InvalidPosition => "a message in the history has no number or no time",
            Self::InvalidOrder => "the messages in the history are not in their order",
            Self::UnknownReference => "the history has no message with this ID",
            Self::AllocationFailed => "there is no memory for the messages of a query",
        })
    }
}

impl std::error::Error for HistoryError {}

/// Selects from the messages of a channel. The caller gives only those that the client may read and
/// whose time is not over, from the oldest to the newest.
pub fn select_history<I>(
    query: &HistoryQuery,
    positions: I,
) -> Result<HistorySelection, HistoryError>
where
    I: ExactSizeIterator<Item = HistoryPosition> + Clone,
{
    validate_position_iter(positions.clone())?;
    let limit = usize::from(query.limit());
    let range = selected_range(query.selector(), limit, positions.clone())?;
    let mut result = Vec::new();
    result
        .try_reserve_exact(range.len())
        .map_err(|_| HistoryError::AllocationFailed)?;
    result.extend(positions.skip(range.start).take(range.len()));
    HistorySelection::new(result)
}

fn validate_positions(positions: &[HistoryPosition]) -> Result<(), HistoryError> {
    validate_position_iter(positions.iter().copied())
}

fn validate_position_iter(
    positions: impl Iterator<Item = HistoryPosition>,
) -> Result<(), HistoryError> {
    let mut previous: Option<HistoryPosition> = None;
    for next in positions {
        if previous.is_some_and(|previous| {
            previous.compare(next) != Ordering::Less
                || previous.received_unix_milliseconds > next.received_unix_milliseconds
        }) {
            return Err(HistoryError::InvalidOrder);
        }
        previous = Some(next);
    }
    Ok(())
}

/// How many messages lie before a reference, and how many are not after it.
struct Boundary {
    before: usize,
    after: usize,
}

fn boundary(
    reference: HistoryReference,
    positions: impl ExactSizeIterator<Item = HistoryPosition>,
) -> Result<Boundary, HistoryError> {
    match reference {
        HistoryReference::Message(message_id) => {
            let index = positions
                .enumerate()
                .find(|(_, position)| position.message_id == message_id)
                .map(|(index, _)| index)
                .ok_or(HistoryError::UnknownReference)?;
            Ok(Boundary {
                before: index,
                after: index + 1,
            })
        }
        HistoryReference::Timestamp(timestamp) => Ok(timestamp_boundary(timestamp, positions)),
    }
}

fn timestamp_boundary(
    timestamp: u64,
    positions: impl Iterator<Item = HistoryPosition>,
) -> Boundary {
    let mut result = Boundary {
        before: 0,
        after: 0,
    };
    for position in
        positions.take_while(|position| position.received_unix_milliseconds <= timestamp)
    {
        result.after += 1;
        result.before += usize::from(position.received_unix_milliseconds < timestamp);
    }
    result
}

fn selected_range<I>(
    selector: HistorySelector,
    limit: usize,
    positions: I,
) -> Result<std::ops::Range<usize>, HistoryError>
where
    I: ExactSizeIterator<Item = HistoryPosition> + Clone,
{
    let length = positions.len();
    match selector {
        HistorySelector::Latest(reference) => {
            let start = reference
                .map(|value| boundary(value, positions))
                .transpose()?
                .map_or(0, |value| value.after);
            Ok(length.saturating_sub(limit).max(start)..length)
        }
        HistorySelector::Before(reference) => {
            let end = boundary(reference, positions)?.before;
            Ok(end.saturating_sub(limit)..end)
        }
        HistorySelector::After(reference) => {
            let start = boundary(reference, positions)?.after;
            Ok(start..start.saturating_add(limit).min(length))
        }
        HistorySelector::Around(reference) => {
            let pivot = boundary(reference, positions)?.before;
            Ok(around_range(pivot, limit, length))
        }
        HistorySelector::Between(first, second) => Ok(between_range(
            boundary(first, positions.clone())?,
            boundary(second, positions)?,
            limit,
        )),
    }
}

fn around_range(pivot: usize, limit: usize, length: usize) -> std::ops::Range<usize> {
    if length == 0 {
        return 0..0;
    }
    let pivot = pivot.min(length - 1);
    let before = (limit - 1) / 2;
    let start = pivot.saturating_sub(before);
    let end = start.saturating_add(limit).min(length);
    end.saturating_sub(limit)..end
}

fn between_range(first: Boundary, second: Boundary, limit: usize) -> std::ops::Range<usize> {
    if first.after <= second.before {
        return first.after..first.after.saturating_add(limit).min(second.before);
    }
    if second.after <= first.before {
        return first.before.saturating_sub(limit).max(second.after)..first.before;
    }
    0..0
}
