#![forbid(unsafe_code)]

//! The link to the coordinator ends while clients wait. Each command is answered once, under its
//! label, and the connection goes on. A client without a session has to come again.

use super::scripted::{LABELS, Quinn, commands, commit_message, lose_link, run_with_quinn};
use super::*;
use crate::test_support::has_tag;

/// How many lines name the label.
fn uses_of(quinn: &Quinn, label: &str) -> usize {
    let lines = quinn.client.sink.lines();
    let named = lines.iter().filter(|line| has_tag(line, "label", label));
    named.count()
}

/// The last words of the answer to a line.
async fn end_of_answer(quinn: &Quinn, label: &str) -> TestResult<String> {
    let answer = labelled_reply(&quinn.client, label).await?;
    let last = answer.last().ok_or("an empty answer")?;
    let words = last
        .rsplit_once(" :")
        .map_or(last.as_str(), |(_, words)| words);
    Ok(words.to_owned())
}

#[tokio::test]
async fn every_command_that_waits_is_answered_once_when_the_link_ends() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.ask_for(LABELS).await?;
        quinn.client.line("@label=sent PRIVMSG #edge :one").await?;
        let (header, _, bytes) = hub.next_request().await?;
        for line in [
            "@label=waits PRIVMSG #edge :two",
            "@label=local TIME",
            "@label=silent NOTICE #edge :three",
            "PING :queued",
        ] {
            quinn.client.line(line).await?;
        }

        lose_link(&hub).await?;
        quinn.client.wait_for(" :queued").await?;
        let unknown = "The outcome of the command is not known";
        assert_eq!(end_of_answer(&quinn, "sent").await?, unknown);
        let unavailable = "The network is unavailable";
        assert_eq!(end_of_answer(&quinn, "waits").await?, unavailable);
        let local = labelled_reply(&quinn.client, "local").await?;
        assert_eq!(commands(&local), ["391"]);
        let silent = labelled_reply(&quinn.client, "silent").await?;
        assert_eq!(commands(&silent), ["ACK"]);

        // The coordinator counts the requests of a connection, so the one
        // that was on its way is sent again. What it does is told by events.
        hub.relink().await?;
        let (_, _, again) = hub.next_request().await?;
        assert_eq!(again, bytes);
        commit_message(&mut hub, &quinn, (&header, &bytes), "one").await?;
        quinn.client.wait_for(" PRIVMSG #Edge :one").await?;
        quinn.settle("resumed").await?;

        quinn.client.line("@label=next PRIVMSG #edge :four").await?;
        let (next, _, next_bytes) = hub.next_request().await?;
        assert_eq!(
            next.replay_key.operation_sequence,
            header.replay_key.operation_sequence + 1
        );
        commit_message(&mut hub, &quinn, (&next, &next_bytes), "four").await?;
        assert_eq!(end_of_answer(&quinn, "next").await?, "four");
        for label in ["sent", "waits", "local", "silent", "next"] {
            assert_eq!(uses_of(&quinn, label), 1, "{label}");
        }
        let late = quinn.heard(" PRIVMSG #Edge :one");
        assert!(late.iter().all(|line| !line.contains("label=")));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_echo_held_for_an_answer_is_sent_with_it_when_the_link_ends() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.ask_for(LABELS).await?;
        quinn.client.line("@label=held PRIVMSG #edge :one").await?;
        hub.next_request().await?;
        hub.state_generation += 1;
        let message = quinn.delivered("one")?;
        hub.event(&message).await?;
        assert!(quinn.heard(" PRIVMSG #Edge :one").is_empty());
        lose_link(&hub).await?;
        let answer = labelled_reply(&quinn.client, "held").await?;
        assert_eq!(commands(&answer), ["BATCH", "PRIVMSG", "FAIL", "BATCH"]);
        Ok(())
    })
    .await
}

/// They are in the answer. If there is none, the client would not know that it has left.
#[tokio::test]
async fn a_client_reads_the_lines_of_its_command_once_with_and_without_the_answer() -> TestResult {
    for is_lost in [false, true] {
        run_with_quinn(|mut hub, mut quinn| async move {
            quinn.ask_for(LABELS).await?;
            quinn.client.line("@label=off PART #edge :Later").await?;
            let (header, _, bytes) = hub.next_request().await?;
            hub.state_generation += 1;
            let parted = quinn.parted(hub.state_generation)?;
            hub.event(&parted).await?;
            let own = " PART #Edge :Later";
            assert!(quinn.heard(own).is_empty(), "the event stays silent");
            let expected: &[&str] = if is_lost {
                lose_link(&hub).await?;
                &["BATCH", "PART", "FAIL", "BATCH"]
            } else {
                let line = WireMessage::new(QUINN, "PART", &["#Edge"], Some("Later"))?;
                hub.answer((&header, &bytes), vec![line]).await?;
                &["PART"]
            };
            let answer = labelled_reply(&quinn.client, "off").await?;
            assert_eq!(commands(&answer), expected);
            quinn.settle("open").await?;
            assert_eq!(quinn.heard(own).len(), 1);
            Ok(())
        })
        .await?;
    }
    Ok(())
}

/// The next command waits until the one before it has its result. Otherwise the client would take
/// the late change for a part of the next answer, which does not have it.
#[tokio::test]
async fn a_client_reads_of_a_late_change_before_its_next_command_runs() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.ask_for(LABELS).await?;
        quinn.client.line("@label=off PART #edge :Later").await?;
        let (header, _, bytes) = hub.next_request().await?;
        lose_link(&hub).await?;
        labelled_reply(&quinn.client, "off").await?;
        hub.relink().await?;
        let (_, _, again) = hub.next_request().await?;
        assert_eq!(again, bytes);
        quinn.client.line("@label=next AWAY :Out").await?;
        // The edge takes one line after the other, so it knows hers when somebody else is connected.
        Client::open(quinn.client.inbox.clone(), 2).await?;
        hub.state_generation += 1;
        let parted = quinn.parted(hub.state_generation)?;
        hub.event(&parted).await?;
        assert_eq!(quinn.heard(" PART #Edge :Later").len(), 1);
        let line = WireMessage::new(QUINN, "PART", &["#Edge"], Some("Later"))?;
        hub.answer((&header, &bytes), vec![line]).await?;
        let (_, next, _) = hub.next_request().await?;
        assert_eq!(asked(&next)?.0, "AWAY Out");
        assert_eq!(quinn.heard(" PART #Edge :Later").len(), 1);
        Ok(())
    })
    .await
}

/// Neither does it matter whether the JOIN itself waits or only its names.
#[tokio::test]
async fn a_join_under_way_does_not_end_the_connection_when_the_link_ends() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.ask_for(LABELS).await?;
        quinn.client.line("@label=new JOIN #new").await?;
        hub.next_request().await?;
        lose_link(&hub).await?;
        let answer = labelled_reply(&quinn.client, "new").await?;
        assert_eq!(commands(&answer), ["FAIL"]);
        quinn.settle("open").await
    })
    .await
}

#[tokio::test]
async fn the_names_of_a_join_end_with_the_reason_when_the_link_ends() -> TestResult {
    run_with_quinn(|mut hub, mut quinn| async move {
        quinn.ask_for(LABELS).await?;
        quinn.client.line("@label=again JOIN #Edge").await?;
        let (header, _, bytes) = hub.next_request().await?;
        let own = WireMessage::new(QUINN, "JOIN", &["#Edge"], None)?;
        hub.state_generation += 1;
        let topic = numeric(331, &["#Edge"], "No topic is set")?;
        hub.answer((&header, &bytes), vec![own, topic]).await?;
        let (_, names, _) = hub.next_request().await?;
        assert_eq!(asked(&names)?, ("NAMES #Edge", false));
        lose_link(&hub).await?;
        let answer = labelled_reply(&quinn.client, "again").await?;
        assert_eq!(commands(&answer), ["BATCH", "JOIN", "331", "FAIL", "BATCH"]);
        assert!(
            answer
                .iter()
                .any(|line| line.contains(" FAIL JOIN UNAVAILABLE "))
        );
        quinn.settle("open").await
    })
    .await
}

/// The coordinator may have opened the session, and others may write to it, but the edge does not
/// know whose it is.
#[tokio::test]
async fn a_client_that_registers_is_turned_away_when_the_link_ends() -> TestResult {
    run_edge_with_closes(|federation, inbox, closes| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut client = Client::open(inbox, 1).await?;
        hub.ack_origin().await?;
        client.line("NICK quinn").await?;
        client.line("USER quinn 0 * :Quinn Real").await?;
        hub.next_request().await?;
        lose_link(&hub).await?;
        client.wait_for(" ERROR ").await?;
        let farewell = [
            ":edge.example NOTICE quinn :USER: The outcome of the command is not known",
            ":edge.example ERROR :Registration rejected",
        ];
        assert_eq!(client.sink.lines(), farewell);
        assert_eq!(client.sink.closed(), Some(CloseReason::Refused));
        client.close(&closes)?;

        // The coordinator ends the session, because the next link does not declare its connection.
        hub.establish().await?;
        hub.resume_base().await?;
        hub.expect_frame(|frame, _| matches!(frame, FederationFrame::OriginReset { .. }))
            .await?;
        let end = hub.next_frame().await?;
        assert!(matches!(end, FederationFrame::OriginEnd { .. }));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn the_last_words_of_a_client_go_over_the_next_link() -> TestResult {
    run_edge_with_closes(|federation, inbox, closes| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let mut quinn = Quinn::enter(&mut hub, inbox).await?;
        quinn.client.line("QUIT :Going home").await?;
        quinn.client.close(&closes)?;
        let (_, _, lost) = hub.next_request().await?;
        lose_link(&hub).await?;
        hub.relink().await?;
        let (_, operation, bytes) = hub.next_request().await?;
        assert_eq!(bytes, lost);
        let FederatedOperation::SessionClose { reason, .. } = operation else {
            return Err("not the end of the session".into());
        };
        assert_eq!(reason, "Going home");
        Ok(())
    })
    .await
}

/// The coordinator has ended the session, and its answer was lost with the link. It confirms no
/// declaration of a connection whose session has ended.
#[tokio::test]
async fn a_client_that_has_left_is_declared_once_more_and_then_deleted() -> TestResult {
    run_edge_with_closes(|federation, inbox, closes| async move {
        let mut hub = Hub::ready(federation).await?;
        let quinn = Quinn::enter(&mut hub, inbox).await?;
        quinn.client.close(&closes)?;
        hub.next_request().await?;
        lose_link(&hub).await?;
        hub.establish().await?;
        hub.synchronize().await?;
        let (frame, _) = hub
            .expect_frame(|frame, _| {
                matches!(
                    frame,
                    FederationFrame::OriginDel { .. } | FederationFrame::Request { .. }
                )
            })
            .await?;
        assert!(matches!(
            frame,
            FederationFrame::OriginDel { generation: 1, .. }
        ));
        lose_link(&hub).await?;
        hub.establish().await?;
        hub.resume_base().await?;
        hub.expect_frame(|frame, _| matches!(frame, FederationFrame::OriginReset { .. }))
            .await?;
        let end = hub.next_frame().await?;
        assert!(matches!(end, FederationFrame::OriginEnd { .. }));
        Ok(())
    })
    .await
}
