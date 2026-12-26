//! A request says which results its edge has. They go with it, so an open connection does not
//! gather rows.
#![forbid(unsafe_code)]

use agenc_relay_storage::StorageError;

use super::declared_together::linked;
use super::retention::{ask, held, visit, write};
use super::stepped_relay::SteppedRelay;
use super::*;

/// The rows of results, and how many results the memory knows.
type Results = ((usize, usize), usize);

fn results(relay: &mut SteppedRelay) -> TestResult<Results> {
    let held = held(relay, &[])?;
    Ok((held.result_rows, held.results))
}

const fn all(count: usize) -> Results {
    ((count, count), count)
}

/// A client that has joined its channel and written to it once.
struct Talker {
    relay: SteppedRelay,
    edge: Edge,
    origin: Origin,
    session: SessionId,
    /// The results of its later messages.
    answers: Vec<(u64, Vec<u8>)>,
}

impl Talker {
    async fn start() -> TestResult<Self> {
        let (mut relay, mut edge) = SteppedRelay::start()?;
        linked(&mut relay, &mut edge).await?;
        let origin = Box::pin(visit(&mut relay, &mut edge, 60)).await?;
        let (session, _) = origin.session.ok_or("session")?;
        Ok(Self {
            relay,
            edge,
            origin,
            session,
            answers: Vec::new(),
        })
    }

    async fn ask(&mut self, sequence: u64, first_unanswered: u64) -> TestResult<Answer> {
        let mut origin = Origin {
            sequence,
            first_unanswered,
            ..self.origin
        };
        let operation = said(self.session, "PRIVMSG #room-60 :hello");
        let answered = async {
            request(&mut self.edge, &mut origin, &operation).await?;
            answer(&mut self.edge, &mut Vec::new()).await
        };
        self.relay.serve(answered).await
    }

    /// Writes a message. The edge needs the results from `first_unanswered` on.
    async fn write(&mut self, first_unanswered: u64) -> TestResult {
        let sequence = self.origin.sequence;
        let answer = self.ask(sequence, first_unanswered).await?;
        self.answers.push((sequence, answer.bytes));
        self.origin.sequence += 1;
        Ok(())
    }

    /// Writes a message when the edge has all results so far.
    async fn write_next(&mut self) -> TestResult {
        self.write(self.origin.sequence).await
    }

    /// Sends the next message with this ID, when the edge has all results so far.
    async fn write_as(&mut self, id: RequestId) -> TestResult {
        self.origin.first_unanswered = self.origin.sequence;
        let operation = said(self.session, "PRIVMSG #room-60 :hello");
        request_as(&mut self.edge, &self.origin, id, &operation).await?;
        self.relay.settle().await
    }

    /// Sends a request again, as the edge has sent it. The answer is the same.
    async fn repeat(&mut self, sequence: u64, first_unanswered: u64) -> TestResult {
        let replayed = self.replayed();
        let answer = self.ask(sequence, first_unanswered).await?;
        let first = self.answers.iter().find(|(known, _)| *known == sequence);
        assert_eq!(first.ok_or("answer")?.1, answer.bytes);
        assert_eq!(self.replayed(), replayed + 1);
        Ok(())
    }

    async fn link_again(&mut self) -> TestResult {
        self.edge.close().await?;
        self.relay
            .serve(async {
                self.edge.establish().await?;
                synchronize_ok(&mut self.edge, &mut [&mut self.origin]).await
            })
            .await
    }

    fn replayed(&self) -> u64 {
        self.relay.coordinator.counters().requests_replayed
    }
}

#[tokio::test]
async fn an_open_connection_keeps_only_its_last_result() -> TestResult {
    let mut talker = Box::pin(Talker::start()).await?;
    // Its registration went with the first request of its session.
    assert_eq!(results(&mut talker.relay)?, all(2));
    for _ in 0..20 {
        talker.write_next().await?;
        assert_eq!(results(&mut talker.relay)?, all(1));
    }
    let last = talker.origin.sequence - 1;

    // The link breaks before the edge has the last result, and then the relay starts again.
    talker.link_again().await?;
    talker.repeat(last, last).await?;
    talker.edge.close().await?;
    talker.relay.restart()?;
    talker.relay.settle().await?;
    assert_eq!(results(&mut talker.relay)?, all(1));
    talker.link_again().await?;
    talker.repeat(last, last).await?;

    talker.write_next().await?;
    assert_eq!(results(&mut talker.relay)?, all(1));
    assert_eq!(talker.relay.coordinator.counters().violations, 0);
    Ok(())
}

#[tokio::test]
async fn a_result_stays_until_the_edge_has_it() -> TestResult {
    let mut talker = Box::pin(Talker::start()).await?;
    // The visit has sent requests 0 and 1. The edge does not get the results of 2 to 4.
    for _ in 2..=4 {
        talker.write(2).await?;
    }
    assert_eq!(results(&mut talker.relay)?, all(3));
    talker.link_again().await?;
    for sequence in 2..=4 {
        talker.repeat(sequence, 2).await?;
    }
    assert_eq!(results(&mut talker.relay)?, all(3));

    // It has 2 and 3 now.
    talker.write(4).await?;
    assert_eq!(results(&mut talker.relay)?, all(2));
    talker.repeat(4, 2).await?;

    // If the edge asks for a result that it had, the connection ends, and with it the session.
    let refused = talker.ask(3, 2).await?.arm;
    assert!(matches!(
        refused,
        ResultArm::Failed(PublicErrorCode::ORIGINEXPIRED)
    ));
    let (_, user) = talker.origin.session.ok_or("session")?;
    assert!(!talker.relay.has_session(user)?);
    Ok(())
}

#[tokio::test]
async fn the_id_of_a_request_can_be_used_again_when_its_result_is_gone() -> TestResult {
    let mut talker = Box::pin(Talker::start()).await?;
    talker.write_next().await?;
    let id = talker.origin.request_id(talker.origin.sequence - 1);
    // The result goes with the next request.
    talker.write_next().await?;
    talker.write_as(id).await?;
    assert!(answer(&mut talker.edge, &mut Vec::new()).await?.is_silent());
    talker.origin.sequence += 1;

    // The result of the request that has the ID now is still there, also after a start.
    for _ in 0..2 {
        talker.write_as(id).await?;
        talker.edge.expect_closed().await?;
        let reason = LinkCloseReason::Violation(Violation::Origin);
        assert_eq!(talker.edge.queue.ended().await, reason);
        talker.relay.restart()?;
        talker.relay.settle().await?;
        talker.link_again().await?;
    }
    talker.write_next().await
}

/// The fault is not the edge's. It gets the result over the next link.
#[tokio::test]
async fn a_result_that_the_storage_cannot_read_ends_the_link() -> TestResult {
    let mut talker = Box::pin(Talker::start()).await?;
    talker.write_next().await?;
    let last = talker.origin.sequence - 1;
    let mut origin = Origin {
        sequence: last,
        first_unanswered: last,
        ..talker.origin
    };
    let operation = said(talker.session, "PRIVMSG #room-60 :hello");
    request(&mut talker.edge, &mut origin, &operation).await?;
    let relay = &mut talker.relay;
    relay.take_in()?;
    let mut read = relay.core.next_storage_read().await?;
    read.result = Err(StorageError::Unavailable);
    let context = relay.core.context_mut()?;
    relay.coordinator.storage_read_completed(context, read);
    let reason = LinkCloseReason::Violation(Violation::Ceiling);
    assert_eq!(talker.edge.queue.ended().await, reason);

    talker.link_again().await?;
    talker.repeat(last, last).await
}

#[tokio::test]
async fn very_many_results_go_with_several_requests() -> TestResult {
    let mut talker = Box::pin(Talker::start()).await?;
    while talker.origin.sequence < 100 {
        talker.write(0).await?;
    }
    assert_eq!(results(&mut talker.relay)?, all(100));
    talker.write_next().await?;
    assert_eq!(results(&mut talker.relay)?, all(100 - 64 + 1));
    talker.write_next().await?;
    assert_eq!(results(&mut talker.relay)?, all(1));
    Ok(())
}

/// A client in `#history`, which has a message.
async fn reader() -> TestResult<Talker> {
    let mut talker = Box::pin(Talker::start()).await?;
    super::history_tests::seed_history(talker.relay.core.context_mut()?)?;
    let session = talker.session;
    let written = async {
        let (edge, origin) = (&mut talker.edge, &mut talker.origin);
        join_channel(edge, origin, session, "#history").await?;
        write(edge, origin, session, "#history").await
    };
    talker.relay.serve(written).await?;
    Ok(talker)
}

#[tokio::test]
async fn the_pages_of_the_history_go_with_the_next_request() -> TestResult {
    let mut talker = Box::pin(reader()).await?;
    talker.write_next().await?;
    let query = super::history_tests::latest(talker.session, 1, None);
    for _ in 0..3 {
        talker.origin.first_unanswered = talker.origin.sequence;
        let asked = ask(&mut talker.edge, &mut talker.origin, &query);
        talker.relay.serve(asked).await?;
        assert_eq!(held(&mut talker.relay, &[])?.pages, 1);
        assert_eq!(results(&mut talker.relay)?, all(1));
    }
    talker.write_next().await?;
    assert_eq!(held(&mut talker.relay, &[])?.pages, 0);
    assert_eq!(results(&mut talker.relay)?, all(1));
    Ok(())
}

#[tokio::test]
async fn a_batch_that_the_storage_refuses_deletes_nothing() -> TestResult {
    let mut talker = Box::pin(Talker::start()).await?;
    let before = results(&mut talker.relay)?;
    talker.origin.first_unanswered = talker.origin.sequence;
    let operation = said(talker.session, "PRIVMSG #room-60 :hello");
    request(&mut talker.edge, &mut talker.origin, &operation).await?;
    talker.relay.take_in()?;
    let relay = &mut talker.relay;
    // First the message, and then the answer that it is refused.
    for _ in 0..2 {
        relay.refuse_batch()?;
        assert_eq!(results(relay)?, before);
    }
    relay.settle().await?;
    assert_eq!(results(relay)?, before);

    talker.edge.expect_closed().await?;
    talker.link_again().await?;
    talker.write_next().await?;
    assert_eq!(results(&mut talker.relay)?, all(1));
    Ok(())
}
