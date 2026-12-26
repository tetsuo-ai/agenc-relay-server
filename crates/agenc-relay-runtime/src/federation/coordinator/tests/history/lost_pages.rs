//! A page that cannot be stored or shown any more ends the answer that it belongs to. Nobody else
//! on the link notices.
#![forbid(unsafe_code)]

use agenc_relay_storage::StorageError;

use super::super::declared_together::linked;
use super::super::retention::{visit, write};
use super::super::stepped_relay::SteppedRelay;
use super::*;
use crate::state_core::fanout::FanoutRequest;

const HOUR: u64 = 3_600;

/// A client in `#history`, which has a message.
struct Reader {
    relay: SteppedRelay,
    edge: Edge,
    origin: Origin,
    session: SessionId,
    /// The owner of the channel.
    owner: DomainTestIdentity,
}

impl Reader {
    async fn start() -> TestResult<Self> {
        let (mut relay, mut edge) = SteppedRelay::start()?;
        linked(&mut relay, &mut edge).await?;
        let mut origin = Box::pin(visit(&mut relay, &mut edge, 60)).await?;
        let (session, _) = origin.session.ok_or("session")?;
        let owner = open_history(relay.core.context_mut()?)?;
        let written = async {
            join_channel(&mut edge, &mut origin, session, "#history").await?;
            write(&mut edge, &mut origin, session, "#history").await
        };
        relay.serve(written).await?;
        Ok(Self {
            relay,
            edge,
            origin,
            session,
            owner,
        })
    }

    /// Writes a message. Nobody may write very many at once.
    async fn write(&mut self) -> TestResult {
        self.relay.wait(1);
        let written = write(&mut self.edge, &mut self.origin, self.session, "#history");
        self.relay.serve(written).await
    }

    /// Asks for the message, until storage has the page to store.
    async fn ask(&mut self) -> TestResult<Vec<u8>> {
        let query = latest(self.session, 5, None);
        let bytes = request(&mut self.edge, &mut self.origin, &query).await?;
        self.work_until_storing().await?;
        Ok(bytes)
    }

    async fn work_until_storing(&mut self) -> TestResult {
        self.relay.take_in()?;
        while !self.relay.core.context_mut()?.is_storing() {
            let read = self.relay.core.next_storage_read().await?;
            let context = self.relay.core.context_mut()?;
            self.relay.coordinator.storage_read_completed(context, read);
        }
        Ok(())
    }

    fn refuse_batch(&mut self) -> TestResult {
        let core = self.relay.core.state_mut()?;
        core.reject_fixture_batch_before_submission(StorageError::LimitExceeded)?;
        let context = self.relay.core.context_mut()?;
        self.relay.coordinator.batch_rejected(context);
        Ok(())
    }

    async fn answer(&mut self) -> TestResult<Answer> {
        let answered = async { answer(&mut self.edge, &mut Vec::new()).await };
        self.relay.serve(answered).await
    }

    async fn repeat(&mut self, request: &[u8]) -> TestResult<Answer> {
        self.relay.serve(retry(&mut self.edge, request)).await
    }

    /// The channel keeps no further messages.
    async fn turn_off(&mut self) -> TestResult {
        let context = self.relay.core.context_mut()?;
        let channel = context
            .domain()
            .resolve_channel(&ChannelNameValue::parse("#history")?);
        let channel = channel.ok_or("channel")?;
        let command = ChannelCommand::History(channel, HistoryPolicy::Off);
        let command = CanonicalCommand::channel(command);
        let decision = agenc_relay_testkit::plan(context.domain(), self.owner, command, None);
        let PlanDecision::Mutation(plan) = decision? else {
            return Err("the history stays on".into());
        };
        let staged = context.stage_durable(plan, FanoutRequest::empty(), None);
        assert!(staged.is_ok());
        self.relay.store().await
    }

    /// How many rows the history has: one for each message, and one for the channel.
    fn rows(&mut self) -> TestResult<usize> {
        Ok(self.relay.rows(TableId::History, 24)?.0)
    }

    async fn link_again(&mut self) -> TestResult {
        self.edge.close().await?;
        let linked = async {
            self.edge.establish().await?;
            synchronize_ok(&mut self.edge, &mut [&mut self.origin]).await
        };
        Box::pin(self.relay.serve(linked)).await
    }
}

fn is_page(answer: &Answer) -> bool {
    matches!(answer.arm, ResultArm::HistoryPage(_))
}

/// Asks for the first page of a long answer, or for a further one.
async fn page(reader: &mut Reader, cursor: Option<[u8; 32]>) -> TestResult<Option<[u8; 32]>> {
    let query = latest(reader.session, 100, cursor);
    let asked = complete(&mut reader.edge, &mut reader.origin, &query);
    match Box::pin(reader.relay.serve(asked)).await?.arm {
        ResultArm::HistoryPage(page) => Ok(page.next_cursor()?),
        ResultArm::Failed(PublicErrorCode::QUERYEXPIRED) => Err("expired".into()),
        _ => Err("neither a page nor its end".into()),
    }
}

#[tokio::test]
async fn a_client_that_leaves_takes_the_rest_of_its_answer_along() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    for _ in 0..7 {
        reader.write().await?;
    }
    page(&mut reader, None).await?;
    assert_eq!(reader.relay.coordinator.history.kept(), 1);
    let quit = FederatedOperation::SessionClose {
        session_id: reader.session,
        reason: "enough".to_owned(),
    };
    let asked = complete(&mut reader.edge, &mut reader.origin, &quit);
    Box::pin(reader.relay.serve(asked)).await?;
    assert_eq!(reader.relay.coordinator.history.kept(), 0);
    Ok(())
}

/// Other clients need its place, also those of the coordinator, whom no edge asks for.
#[tokio::test]
async fn an_answer_that_nobody_goes_on_reading_ends_by_itself() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    for _ in 0..7 {
        reader.write().await?;
    }
    page(&mut reader, None).await?;
    for (seconds, kept) in [(59, 1), (1, 0)] {
        reader.relay.wait(seconds);
        let context = reader.relay.core.context_mut()?;
        reader.relay.coordinator.minute_is_over(context);
        assert_eq!(reader.relay.coordinator.history.kept(), kept);
    }
    Ok(())
}

/// The message itself is still there.
#[tokio::test]
async fn a_page_is_sent_again_for_ten_minutes() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    let bytes = reader.ask().await?;
    let first = reader.answer().await?;
    reader.relay.wait(599);
    assert_eq!(reader.repeat(&bytes).await?.bytes, first.bytes);
    reader.relay.wait(1);
    let late = reader.repeat(&bytes).await?;
    assert!(matches!(late.arm, ResultArm::HistoryExpired { .. }));
    Ok(())
}

/// The channel keeps no messages any more, and the last ones are too old.
#[tokio::test]
async fn the_history_of_a_channel_stays_until_its_last_page_has_arrived() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    page(&mut reader, None).await?;
    reader.turn_off().await?;
    assert_eq!(reader.rows()?, 2);
    reader.relay.wait(HOUR);
    reader.write().await?;
    assert_eq!(reader.rows()?, 1);
    reader.origin.first_unanswered = reader.origin.sequence;
    reader.write().await?;
    assert_eq!(reader.rows()?, 0);
    Ok(())
}

/// A client may take a minute for a page and ten minutes for all of them.
#[tokio::test]
async fn the_rest_of_an_answer_is_kept_for_a_limited_time() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    for _ in 0..90 {
        reader.write().await?;
    }
    for (pause, pages) in [(60, 0), (59, 10)] {
        let mut cursor = page(&mut reader, None).await?;
        for _ in 0..pages {
            reader.relay.wait(pause);
            cursor = page(&mut reader, cursor).await?;
            assert!(cursor.is_some());
        }
        reader.relay.wait(pause);
        let late = page(&mut reader, cursor).await;
        assert!(late.is_err_and(|error| error.to_string() == "expired"));
    }
    Ok(())
}

#[tokio::test]
async fn a_page_that_storage_refuses_ends_its_answer_and_not_the_link() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    let bytes = reader.ask().await?;
    reader.refuse_batch()?;
    let refused = reader.answer().await?;
    assert!(matches!(
        refused.arm,
        ResultArm::Failed(PublicErrorCode::QUERYEXPIRED)
    ));
    assert_eq!(reader.repeat(&bytes).await?.bytes, refused.bytes);

    reader.origin.sequence += 1;
    reader.ask().await?;
    assert!(is_page(&reader.answer().await?));
    assert_eq!(reader.relay.coordinator.counters().violations, 0);
    Ok(())
}

/// Otherwise its client would wait for ever.
#[tokio::test]
async fn an_edge_asks_again_for_a_page_if_storage_refuses_every_answer() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    reader.ask().await?;
    reader.refuse_batch()?;
    reader.refuse_batch()?;
    reader.edge.expect_closed().await?;
    reader.link_again().await?;
    reader.ask().await?;
    assert!(is_page(&reader.answer().await?));
    Ok(())
}

#[tokio::test]
async fn an_edge_asks_again_if_storage_refuses_to_note_that_a_page_has_expired() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    let bytes = reader.ask().await?;
    assert!(is_page(&reader.answer().await?));
    reader.relay.wait(HOUR);
    send_again(&mut reader.edge, &bytes).await?;
    reader.work_until_storing().await?;
    reader.refuse_batch()?;
    reader.edge.expect_closed().await?;
    reader.link_again().await?;
    let shown = reader.repeat(&bytes).await?;
    assert!(matches!(shown.arm, ResultArm::HistoryExpired { .. }));
    Ok(())
}

#[tokio::test]
async fn a_stop_waits_until_a_page_is_read_and_stored() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    let query = latest(reader.session, 5, None);
    request(&mut reader.edge, &mut reader.origin, &query).await?;
    reader.relay.take_in()?;
    assert!(!reader.relay.core.context_mut()?.is_storing());
    assert!(!reader.relay.coordinator.is_settled(), "storage reads");
    reader.work_until_storing().await?;
    assert!(!reader.relay.coordinator.is_settled(), "storage writes");
    reader.relay.store().await?;
    assert!(reader.relay.coordinator.is_settled());
    Ok(())
}

/// The answer needs no row of its own, so it does not matter whether storage is busy again.
#[tokio::test]
async fn a_message_whose_time_is_over_is_not_shown_after_its_page_was_stored() -> TestResult {
    let mut reader = Box::pin(Reader::start()).await?;
    let bytes = reader.ask().await?;
    let shown = {
        let relay = &mut reader.relay;
        relay.wait(HOUR);
        relay.core.commit_staged_batch().await?;
        let context = relay.core.context_mut()?;
        assert!(context.is_storing(), "the message is being deleted");
        relay.coordinator.batch_applied(context);
        reader.answer().await?
    };
    assert!(matches!(shown.arm, ResultArm::HistoryExpired { .. }));
    assert_eq!(reader.repeat(&bytes).await?.bytes, shown.bytes);
    assert_eq!(reader.relay.coordinator.counters().violations, 0);
    Ok(())
}
