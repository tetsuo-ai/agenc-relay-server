//! The answer to a JOIN with a label is one batch, also if its names have to wait until the client
//! has read enough.

#![forbid(unsafe_code)]

use super::*;
use crate::test_support::labelled_answer;

const REGISTER: &[(u64, &str)] = &[
    (1, "CAP REQ :message-tags batch labeled-response"),
    (1, "NICK alice"),
    (1, "USER alice 0 * :Alice"),
    (1, "CAP END"),
    (1, "WAIT  001 "),
];
const JOIN: &str = "@label=join JOIN #room";
/// The number of the first line after [`JOIN`].
const NEXT: u64 = 6;

/// Requires that the whole answer to [`JOIN`] comes before the first line with `next`.
fn assert_join_is_answered(lines: &[String], next: &str) -> TestResult {
    let next = lines.iter().position(|line| line.contains(next));
    let before = &lines[..next.ok_or("the next command was not answered")?];
    let answer = labelled_answer(before, "join").ok_or("the JOIN was not answered")?;
    let expected = [
        " BATCH +",
        " JOIN #room",
        " 331 alice #room ",
        " 353 alice = #room ",
        " 366 alice #room ",
        " BATCH -",
    ];
    assert_eq!(answer.len(), expected.len(), "{lines:?}");
    for (line, content) in answer.iter().zip(expected) {
        assert!(line.contains(content), "no {content:?} in place: {lines:?}");
    }
    Ok(())
}

#[tokio::test]
async fn the_answer_to_a_join_is_one_batch() -> TestResult {
    let script = [REGISTER, &[(1, JOIN), (1, "TIME"), (1, "WAIT  391 ")]].concat();
    assert_join_is_answered(&play(1, &script).await?[0], " 391 ")
}

/// Registers a client that joins the channel while half of its queue is full.
async fn join_slowly(
    inbox: &mpsc::Sender<StateCoreMessage>,
    sinks: &[Arc<FrameSink>],
) -> TestResult {
    open_connections(inbox, sinks).await?;
    drive_script(inbox, sinks, REGISTER).await?;
    sinks[0].set_congested(true);
    let sequence = NEXT - 1;
    send(inbox, line(sinks[0].generation(), sequence, JOIN)?).await?;
    drive_script(inbox, sinks, &[(1, "WAIT  331 ")]).await
}

#[tokio::test]
async fn commands_wait_until_the_client_has_got_all_names() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let sinks = connections(1);
    serve(fixture.take_run_parts()?, async |controls| {
        join_slowly(&controls.inbox, &sinks).await?;
        for (sequence, command) in (NEXT..).zip(["AWAY :busy", "PING :end"]) {
            send(
                &controls.inbox,
                line(sinks[0].generation(), sequence, command)?,
            )
            .await?;
        }
        // The relay looks at the queue of the client several times.
        tokio::time::sleep(Duration::from_millis(200)).await;
        for later in [" 353 ", " 306 ", " PONG "] {
            assert!(!sinks[0].has_line(later), "{later}: {:?}", sinks[0].lines());
        }
        sinks[0].set_congested(false);
        drive_script(&controls.inbox, &sinks, &[(1, "WAIT PONG ")]).await
    })
    .await?;
    assert_join_is_answered(&sinks[0].lines(), " 306 ")
}

/// What waits takes memory. If there is none, the connection ends, and nothing of it is left.
#[tokio::test]
async fn a_client_whose_command_has_no_memory_to_wait_is_closed() -> TestResult {
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    let budget = Arc::clone(&fixture.context_mut()?.budget);
    let sinks = connections(1);
    serve(fixture.take_run_parts()?, async |controls| {
        join_slowly(&controls.inbox, &sinks).await?;
        let all = budget.try_acquire(budget.available())?;
        assert_eq!(budget.available(), 0);
        send(
            &controls.inbox,
            line(sinks[0].generation(), NEXT, "AWAY :busy")?,
        )
        .await?;
        let is_closed = async {
            while sinks[0].closed().is_none() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        tokio::time::timeout(PATIENCE, is_closed).await?;
        drop(all);
        Ok(())
    })
    .await?;
    assert_eq!(budget.charged(), 0);
    for later in [" 353 ", " 306 "] {
        assert!(!sinks[0].has_line(later), "{later}: {:?}", sinks[0].lines());
    }
    Ok(())
}
