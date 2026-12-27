#![forbid(unsafe_code)]

//! Which messages of the history a query returns.

use agenc_relay_domain::{
    CanonicalCommand, CanonicalCommandView, ChannelCommand, HistoryError, HistoryPolicy,
    HistoryPosition, HistoryQuery, HistoryReference, HistorySelection, HistorySelector,
    select_history,
};
use agenc_relay_types::{ChannelInstanceId, MessageId};

/// Eight messages, one in each second. Their IDs fall while their numbers rise.
fn positions() -> Result<Vec<HistoryPosition>, HistoryError> {
    (1_u8..=8)
        .map(|sequence| {
            HistoryPosition::new(
                u64::from(sequence),
                MessageId::from_bytes([9 - sequence; 16]),
                u64::from(sequence) * 1_000,
            )
        })
        .collect()
}

const fn message(sequence: u8) -> HistoryReference {
    HistoryReference::Message(MessageId::from_bytes([9 - sequence; 16]))
}

const fn time(milliseconds: u64) -> HistoryReference {
    HistoryReference::Timestamp(milliseconds)
}

/// The numbers of the messages that a query returns.
fn numbers(
    positions: &[HistoryPosition],
    selector: HistorySelector,
    limit: u16,
) -> Result<Vec<u64>, HistoryError> {
    let query = HistoryQuery::new(selector, limit)?;
    let selection = select_history(&query, positions.iter().copied())?;
    let numbers = selection.positions().iter();
    Ok(numbers
        .map(|position| position.channel_sequence())
        .collect())
}

fn selected(selector: HistorySelector, limit: u16) -> Result<Vec<u64>, HistoryError> {
    numbers(&positions()?, selector, limit)
}

#[test]
fn a_query_returns_the_nearest_messages_without_the_reference_itself() -> Result<(), HistoryError> {
    let queries = [
        (HistorySelector::Latest(None), [6, 7, 8].as_slice()),
        (HistorySelector::Latest(Some(message(3))), &[6, 7, 8]),
        (HistorySelector::Latest(Some(message(7))), &[8]),
        (HistorySelector::Before(message(5)), &[2, 3, 4]),
        (HistorySelector::After(message(3)), &[4, 5, 6]),
        (HistorySelector::After(time(0)), &[1, 2, 3]),
        (HistorySelector::Before(time(99_000)), &[6, 7, 8]),
    ];
    for (selector, expected) in queries {
        assert_eq!(selected(selector, 3)?, expected, "{selector:?}");
    }
    Ok(())
}

#[test]
fn between_begins_next_to_the_first_reference() -> Result<(), HistoryError> {
    let between = HistorySelector::Between;
    let queries = [
        (between(message(2), message(7)), 2, [3, 4].as_slice()),
        (between(message(7), message(2)), 2, &[5, 6]),
        (between(time(2_000), message(7)), 2, &[3, 4]),
        (between(message(7), time(2_000)), 2, &[5, 6]),
        (between(time(7_000), time(2_000)), 100, &[3, 4, 5, 6]),
        (between(message(3), time(3_000)), 100, &[]),
        (between(time(3_000), time(3_000)), 100, &[]),
    ];
    for (selector, limit, expected) in queries {
        assert_eq!(selected(selector, limit)?, expected, "{selector:?}");
    }
    Ok(())
}

/// If there are too few messages on one side, there are more from the other.
#[test]
fn around_returns_the_reference_and_what_is_nearest_to_it() -> Result<(), HistoryError> {
    let queries = [
        (message(5), 1, [5].as_slice()),
        (message(5), 4, &[4, 5, 6, 7]),
        (message(1), 4, &[1, 2, 3, 4]),
        (message(8), 4, &[5, 6, 7, 8]),
        (time(4_001), 3, &[4, 5, 6]),
        (time(99_000), 3, &[6, 7, 8]),
    ];
    for (reference, limit, expected) in queries {
        let selector = HistorySelector::Around(reference);
        assert_eq!(selected(selector, limit)?, expected, "{selector:?}");
    }
    Ok(())
}

#[test]
fn a_time_leaves_out_every_message_of_this_time() -> Result<(), HistoryError> {
    let rows = [
        HistoryPosition::new(1, MessageId::from_bytes([4; 16]), 1_000)?,
        HistoryPosition::new(2, MessageId::from_bytes([3; 16]), 2_000)?,
        HistoryPosition::new(3, MessageId::from_bytes([2; 16]), 2_000)?,
        HistoryPosition::new(4, MessageId::from_bytes([1; 16]), 3_000)?,
    ];
    let before = HistorySelector::Before(time(2_000));
    assert_eq!(numbers(&rows, before, 100)?, [1]);
    let after = HistorySelector::After(time(2_000));
    assert_eq!(numbers(&rows, after, 100)?, [4]);
    let around = HistorySelector::Around(time(2_000));
    assert_eq!(numbers(&rows, around, 1)?, [2]);
    Ok(())
}

#[test]
fn an_empty_history_is_no_error_and_an_unknown_message_is_one() -> Result<(), HistoryError> {
    for selector in [
        HistorySelector::Latest(None),
        HistorySelector::Around(time(1)),
    ] {
        assert_eq!(numbers(&[], selector, 100)?, [0; 0]);
    }
    let unknown = HistoryReference::Message(MessageId::from_bytes([99; 16]));
    for selector in [
        HistorySelector::After(unknown),
        HistorySelector::Between(message(2), unknown),
    ] {
        let refused = selected(selector, 1);
        assert_eq!(refused, Err(HistoryError::UnknownReference));
    }
    Ok(())
}

#[test]
fn a_query_is_for_1_to_100_messages() {
    for (limit, is_valid) in [(0, false), (1, true), (100, true), (101, false)] {
        let query = HistoryQuery::new(HistorySelector::Latest(None), limit);
        assert_eq!(query.is_ok(), is_valid, "{limit}");
    }
}

#[test]
fn a_selection_of_another_relay_is_checked() -> Result<(), HistoryError> {
    let id = MessageId::from_bytes([1; 16]);
    for (number, milliseconds) in [(0, 1), (1, 0)] {
        let position = HistoryPosition::new(number, id, milliseconds);
        assert_eq!(position, Err(HistoryError::InvalidPosition));
    }
    let mut backwards = positions()?;
    backwards.reverse();
    let one = HistoryPosition::new(1, id, 1)?;
    for (positions, error) in [
        (backwards, HistoryError::InvalidOrder),
        (vec![one; 2], HistoryError::InvalidOrder),
        (vec![one; 101], HistoryError::InvalidLimit),
    ] {
        assert_eq!(HistorySelection::new(positions), Err(error));
    }
    let many = (1..=100).map(|number| HistoryPosition::new(number, id, 1));
    let many = many.collect::<Result<Vec<_>, _>>()?;
    let selection = HistorySelection::new(many.clone())?;
    assert_eq!(selection.positions(), many);
    Ok(())
}

#[test]
fn on_stands_for_the_time_of_the_network() -> Result<(), Box<dyn std::error::Error>> {
    let channel = ChannelInstanceId::from_bytes([1; 16]);
    let on = || CanonicalCommand::channel(ChannelCommand::HistoryDefault(channel));
    let command = on().resolve_history_default(HistoryPolicy::SevenDays)?;
    let CanonicalCommandView::Channel(command) = command.view() else {
        return Err("not a command for a channel".into());
    };
    let expected = ChannelCommand::History(channel, HistoryPolicy::SevenDays);
    assert_eq!(command, expected);
    assert!(on().resolve_history_default(HistoryPolicy::Off).is_err());
    Ok(())
}
