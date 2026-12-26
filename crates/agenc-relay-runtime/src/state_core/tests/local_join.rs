//! The names after a JOIN wait until the client has read enough.

#![forbid(unsafe_code)]

use super::*;
use crate::test_support::labelled_answer;

async fn local_line(
    inbox: &mpsc::Sender<StateCoreMessage>,
    sequence: &mut u64,
    line: &str,
) -> TestResult {
    *sequence += 1;
    let message = parse_message(FramedLine::new(line)?)?.ok_or("empty line")?;
    send(
        inbox,
        StateCoreMessage::Line {
            generation: ConnectionGeneration::new(1),
            sequence: *sequence,
            message: Box::new(message),
            place: None,
        },
    )
    .await
}

async fn begin_paused_join(
    inbox: &mpsc::Sender<StateCoreMessage>,
    sink: &Arc<FrameSink>,
) -> TestResult<u64> {
    let mut sequence = 0;
    for line in [
        "CAP LS 302",
        "NICK alice",
        "USER alice 0 * :Alice",
        "CAP REQ :message-tags batch labeled-response",
        "CAP END",
    ] {
        local_line(inbox, &mut sequence, line).await?;
    }
    let recorded = [Arc::clone(sink)];
    drive_script(inbox, &recorded, &[(1, "WAIT  001 ")]).await?;
    sink.set_congested(true);
    local_line(inbox, &mut sequence, "@label=local-join JOIN #local-join").await?;
    drive_script(inbox, &recorded, &[(1, "WAIT  331 ")]).await?;
    Ok(sequence)
}

async fn drive_paused_join(
    inbox: &mpsc::Sender<StateCoreMessage>,
    sink: &Arc<FrameSink>,
) -> TestResult {
    let mut sequence = begin_paused_join(inbox, sink).await?;
    let recorded = [Arc::clone(sink)];
    local_line(inbox, &mut sequence, "AWAY :queued-behind-join").await?;
    local_line(inbox, &mut sequence, "PING :after-queued-command").await?;
    // The relay looks at the queue of the client several times.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let paused = sink.lines();
    for later in [" 353 ", " 306 ", " PONG "] {
        assert!(
            !paused.iter().any(|line| line.contains(later)),
            "{later:?} waits until the queue is less than half full: {paused:?}"
        );
    }
    sink.set_congested(false);
    drive_script(inbox, &recorded, &[(1, "WAIT PONG ")]).await?;
    local_line(inbox, &mut sequence, "QUIT :done").await?;
    Ok(())
}

#[tokio::test]
async fn a_local_join_uses_one_label_batch_and_blocks_commands_until_names_can_resume() -> TestResult
{
    let sink = FrameSink::new(ConnectionGeneration::new(1), true);
    let (exit, (_inbox, sink, stopped)) = run_core(true, |inbox, lifecycle, _token| async move {
        let (acknowledgement, accepted) = oneshot::channel();
        send(
            &inbox,
            StateCoreMessage::Opened {
                generation: ConnectionGeneration::new(1),
                purpose: ListenerPurpose::ClientOnion,
                source: SourceAddressKey::onion_listener(),
                sink: Arc::clone(&sink) as Arc<dyn ClientSink>,
                acknowledgement,
            },
        )
        .await?;
        assert!(matches!(accepted.await?, ConnectionOpenOutcome::Accepted));
        drive_paused_join(&inbox, &sink).await?;
        let stopped = lifecycle.request(LifecyclePhase::Stop).await;
        Ok((inbox, sink, stopped))
    })
    .await?;
    assert!(stopped.is_ok());
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    let lines = sink.lines();
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("@label=local-join "))
            .count(),
        1
    );
    let resumed = lines
        .iter()
        .position(|line| line.contains(" 306 "))
        .ok_or("resumed AWAY")?;
    let before_away = lines.get(..resumed).ok_or("no line before AWAY")?;
    let answer = labelled_answer(before_away, "local-join").ok_or("the JOIN was not answered")?;
    let expected = [" BATCH +", " JOIN ", " 331 ", " 353 ", " 366 ", " BATCH -"];
    assert_eq!(answer.len(), expected.len(), "{answer:?}");
    for (line, content) in answer.iter().zip(expected) {
        assert!(
            line.contains(content),
            "no {content:?} in place: {answer:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn local_deferred_input_refuses_exhausted_backing_and_releases_every_permit() -> TestResult {
    use crate::budget::{BoundedMemoryCharges, MemoryBudgetPort, MemoryCharge};
    let sink = FrameSink::new(ConnectionGeneration::new(1), true);
    let (exit, (_inbox, sink, budget, closed, stopped)) = run_core_with(
        true,
        |fixture| Ok(Arc::clone(&fixture.context_mut()?.budget)),
        |inbox, lifecycle, _token, budget| async move {
            let (acknowledgement, accepted) = oneshot::channel();
            send(
                &inbox,
                StateCoreMessage::Opened {
                    generation: ConnectionGeneration::new(1),
                    purpose: ListenerPurpose::ClientOnion,
                    source: SourceAddressKey::onion_listener(),
                    sink: Arc::clone(&sink) as Arc<dyn ClientSink>,
                    acknowledgement,
                },
            )
            .await?;
            assert!(matches!(accepted.await?, ConnectionOpenOutcome::Accepted));
            let mut sequence = begin_paused_join(&inbox, &sink).await?;
            let exhausted =
                budget.try_acquire_batch(BoundedMemoryCharges::new(&[MemoryCharge::fixed(
                    budget.available(),
                )])?)?;
            assert_eq!(budget.available(), 0);
            local_line(&inbox, &mut sequence, "AWAY :cannot-retain-without-backing").await?;
            let closed = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while sink.closed().is_none() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            })
            .await
            .is_ok();
            drop(exhausted);
            let stopped = lifecycle.request(LifecyclePhase::Stop).await;
            Ok((inbox, sink, budget, closed, stopped))
        },
    )
    .await?;
    assert!(stopped.is_ok());
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    assert!(
        closed,
        "deferred parsed input must reserve its retained backing"
    );
    assert_eq!(budget.available(), budget.capacity());
    assert!(
        !sink
            .lines()
            .iter()
            .any(|line| line.contains(" 353 ") || line.contains(" 306 "))
    );
    Ok(())
}

/// Registers one guest with labeled responses, sends a labeled JOIN of
/// `channel` and then a labeled TIME, and returns every line it received.
async fn labeled_join_then_time(channel: &str) -> TestResult<Vec<String>> {
    let join = format!("@label=join JOIN {channel}");
    let script = [
        (1, "CAP LS 302"),
        (1, "NICK alice"),
        (1, "USER alice 0 * :Alice"),
        (1, "CAP REQ :message-tags batch labeled-response"),
        (1, "CAP END"),
        (1, "WAIT  001 "),
        (1, join.as_str()),
        (1, "@label=time TIME"),
        (1, "WAIT  391 "),
        (1, "QUIT :done"),
    ];
    let sinks = vec![FrameSink::new(ConnectionGeneration::new(1), true)];
    let (exit, (_inbox, sinks, stopped)) = run_core(true, |inbox, lifecycle, _token| async move {
        let _outcomes = open_connections(&inbox, &sinks).await?;
        drive_script(&inbox, &sinks, &script).await?;
        let stopped = lifecycle.request(LifecyclePhase::Stop).await;
        Ok((inbox, sinks, stopped))
    })
    .await?;
    assert!(stopped.is_ok());
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(sinks.first().ok_or("no sink")?.lines())
}

/// The JOIN's label opens exactly one batch carrying the JOIN echo, the topic
/// reply, the names and their end, and that batch closes before the labeled
/// TIME reply.
fn assert_join_batch_then_time(lines: &[String], channel: &str) -> TestResult {
    let time = lines
        .iter()
        .position(|line| line.starts_with("@label=time ") && line.contains(" 391 alice "))
        .ok_or("the labeled TIME must be answered")?;
    let before_time = lines.get(..time).ok_or("no line before TIME")?;
    let answer = labelled_answer(before_time, "join").ok_or("the JOIN must be answered")?;
    let expected = [
        " BATCH +".to_owned(),
        format!(" JOIN {channel}"),
        format!(" 331 alice {channel} "),
        format!(" 353 alice = {channel} "),
        format!(" 366 alice {channel} "),
        " BATCH -".to_owned(),
    ];
    assert_eq!(answer.len(), expected.len(), "{lines:?}");
    for (line, content) in answer.iter().zip(&expected) {
        assert!(line.contains(content), "no {content:?} in place: {lines:?}");
    }
    Ok(())
}

/// The JOIN waits for its storage commit before its snapshot opens.
#[tokio::test]
async fn a_join_answers_its_label_batch_and_the_next_command() -> TestResult {
    let lines = labeled_join_then_time("#room").await?;
    assert_join_batch_then_time(&lines, "#room")
}
