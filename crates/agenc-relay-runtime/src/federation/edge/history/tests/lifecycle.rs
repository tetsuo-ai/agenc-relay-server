//! A read from its first request to its last page, and what ends it early.
#![forbid(unsafe_code)]

use super::refusals::{rebuilt, receive_page};
use super::*;

/// One change to a successor page's metadata and messages.
type PageEdit = fn(&mut HistoryPageMetadata, &mut Vec<HistoryMessageRecord>);

const NEXT: [u8; 32] = [21; 32];

fn session(edge: &EdgeFederation) -> TestResult<agenc_relay_types::SessionId> {
    let origin = edge.origins.get(&GENERATION).ok_or("origin")?;
    Ok(origin.session.ok_or("session")?.0)
}

fn sequence(edge: &EdgeFederation) -> TestResult<u64> {
    Ok(edge.origins.get(&GENERATION).ok_or("origin")?.sequence)
}

/// Asks for the first page, or for the one at `cursor`.
fn ask_for(
    fixture: &mut StateCoreFixture,
    edge: &mut EdgeFederation,
    cursor: Option<[u8; 32]>,
) -> TestResult<Result<(), DomainError>> {
    let mut command = command(session(edge)?);
    command.cursor = cursor;
    let context = fixture.context_mut()?;
    let asked = ask(edge, context, GENERATION, line()?, command);
    Ok(asked.map_err(|(_, error)| error))
}

#[tokio::test]
async fn a_read_that_cannot_be_asked_for_consumes_no_sequence() -> TestResult {
    let (mut fixture, mut edge, _) = fixture()?;
    edge.pending.remove(&ID).ok_or("pending")?;
    edge.history.reads.clear();
    let origin = edge.origins.get_mut(&GENERATION).ok_or("origin")?;
    origin.sequence = u64::MAX;
    let asked = ask_for(&mut fixture, &mut edge, None)?;
    assert_eq!(asked, Err(DomainError::InvariantViolation));
    assert_eq!(sequence(&edge)?, u64::MAX);
    assert!(edge.history.reads.is_empty());
    assert_eq!(edge.pending.len(), 0);
    Ok(())
}

/// The coordinator has the time. It says which messages are too old.
#[tokio::test]
async fn a_page_is_shown_whatever_the_clock_of_the_edge_says() -> TestResult {
    for clock in [None, Some(0), Some(4_000_000_000)] {
        let (mut fixture, mut edge, page) = fixture()?;
        fixture.context_mut()?.set_untrusted_wall_for_test(clock);
        let completions = receive_page(&mut fixture, &mut edge, first_page(&page)?)?;
        let completions = completions.map_err(|error| format!("{error:?}"))?;
        let (answer, next) = answered(&completions)?;
        assert_eq!((commands(answer), next), (vec!["PRIVMSG"], Some(NEXT)));
        let asked = ask_for(&mut fixture, &mut edge, Some(NEXT))?;
        assert_eq!(asked, Ok(()), "{clock:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_page_shows_who_said_its_messages() -> TestResult {
    let (mut fixture, mut edge, page) = fixture()?;
    let completions = receive_page(&mut fixture, &mut edge, page)?;
    let completions = completions.map_err(|error| format!("{error:?}"))?;
    let (answer, next) = answered(&completions)?;
    assert_eq!(next, None);
    let [message] = answer.lines.as_slice() else {
        return Err(format!("not one message: {:?}", commands(answer)).into());
    };
    let message = crate::test_support::text_of(message);
    let cloak = agenc_relay_testkit::deterministic_cloak(1)?;
    let expected = format!(
        ":old-sender!u-{}@h-{}.invalid PRIVMSG #room :history must wait",
        std::str::from_utf8(cloak.user_component())?,
        std::str::from_utf8(cloak.host_component())?,
    );
    assert_eq!(message, expected);
    assert_eq!(edge.pending.len(), 0);
    assert!(edge.history.reads.is_empty());
    Ok(())
}

/// The first of several pages.
fn first_page(page: &HistoryPage) -> TestResult<HistoryPage> {
    rebuilt(page, |metadata, _| metadata.next_cursor = Some(NEXT))
}

/// The second page of a read of two.
fn last_page(page: &HistoryPage) -> TestResult<HistoryPage> {
    rebuilt(page, |metadata, messages| {
        metadata.page_sequence = 1;
        for message in messages {
            message.channel_sequence = 21;
        }
    })
}

/// The fixture after the first page of several, with the request for the next one.
fn paged() -> TestResult<(StateCoreFixture, EdgeFederation, HistoryPage)> {
    let (mut fixture, mut edge, page) = fixture()?;
    let completions = receive_page(&mut fixture, &mut edge, first_page(&page)?)?;
    let completions = completions.map_err(|error| format!("{error:?}"))?;
    let (answer, next) = answered(&completions)?;
    assert_eq!((commands(answer), next), (vec!["PRIVMSG"], Some(NEXT)));
    assert_eq!(edge.pending.len(), 0);
    let read = edge.history.reads.get(&GENERATION).ok_or("read")?;
    assert_eq!((read.page, read.count, read.last_sequence), (1, 1, 20));
    assert_eq!(ask_for(&mut fixture, &mut edge, next)?, Ok(()));
    assert_eq!(edge.pending.len(), 1);
    Ok((fixture, edge, page))
}

#[tokio::test]
async fn a_read_ends_with_its_last_page() -> TestResult {
    let (mut fixture, mut edge, page) = paged()?;
    let completions = receive_page(&mut fixture, &mut edge, last_page(&page)?)?;
    let completions = completions.map_err(|error| format!("{error:?}"))?;
    let (answer, next) = answered(&completions)?;
    assert_eq!((commands(answer), next), (vec!["PRIVMSG"], None));
    assert_eq!(edge.pending.len(), 0);
    assert!(edge.history.reads.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_new_read_does_not_go_on_with_the_last_one() -> TestResult {
    let (mut fixture, mut edge, page) = paged()?;
    let completions = receive_page(&mut fixture, &mut edge, {
        rebuilt(&page, |metadata, messages| {
            metadata.page_sequence = 1;
            metadata.next_cursor = Some(NEXT);
            for message in messages {
                message.channel_sequence = 21;
            }
        })?
    })?;
    assert!(completions.is_ok());
    // Its client did not read on.
    assert_eq!(ask_for(&mut fixture, &mut edge, None)?, Ok(()));
    let completions = receive_page(&mut fixture, &mut edge, page)?;
    let completions = completions.map_err(|error| format!("{error:?}"))?;
    let (answer, next) = answered(&completions)?;
    assert_eq!((commands(answer), next), (vec!["PRIVMSG"], None));
    Ok(())
}

#[tokio::test]
async fn a_successor_page_must_advance_the_read_it_continues() -> TestResult {
    let edits: [PageEdit; 2] = [
        |metadata, _| metadata.page_sequence = 1,
        |metadata, messages| {
            metadata.page_sequence = 1;
            metadata.snapshot_token = [66; 32];
            for message in messages {
                message.channel_sequence = 21;
            }
        },
    ];
    for edit in edits {
        let (mut fixture, mut edge, page) = paged()?;
        let outcome = receive_page(&mut fixture, &mut edge, rebuilt(&page, edit)?)?;
        assert_eq!(outcome.err(), Some(Violation::Consistency));
        assert_eq!(edge.pending.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_page_with_more_messages_than_a_read_may_have_is_refused() -> TestResult {
    let (mut fixture, mut edge, page) = paged()?;
    let read = edge.history.reads.get_mut(&GENERATION).ok_or("read")?;
    read.count = usize::from(MAX_HISTORY_RESULTS);
    let outcome = receive_page(&mut fixture, &mut edge, last_page(&page)?)?;
    assert_eq!(outcome.err(), Some(Violation::Consistency));
    Ok(())
}

#[tokio::test]
async fn a_client_that_leaves_takes_its_read_with_it() -> TestResult {
    let (mut fixture, mut edge, _) = paged()?;
    edge.connection_closed(fixture.context_mut()?, GENERATION, "");
    let is_read = |(_, request): (&RequestId, &request::PendingRequest)| {
        matches!(request.kind, PendingKind::History { .. })
    };
    assert!(!edge.pending.iter().any(is_read));
    assert!(edge.history.reads.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_read_on_its_way_ends_with_the_link_and_its_late_page_is_dropped() -> TestResult {
    let (mut fixture, mut edge, page) = paged()?;
    edge.phase = Phase::Down;
    let completions = link_loss::answer_waiting(&mut edge);
    assert_eq!(unanswered(&completions)?, Unanswered::LinkLost);
    assert!(edge.history.reads.is_empty());
    assert_eq!(edge.pending.len(), 1, "it is sent again");

    edge.phase = Phase::Active;
    let completions = receive_page(&mut fixture, &mut edge, last_page(&page)?)?;
    let completions = completions.map_err(|error| format!("{error:?}"))?;
    assert!(answered(&completions).is_err(), "nobody waits for it");
    assert_eq!(edge.pending.len(), 0);
    Ok(())
}
