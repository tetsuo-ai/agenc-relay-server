#![forbid(unsafe_code)]

//! The link to the coordinator ends while commands wait: each is answered
//! once, under its label, and the connection goes on.

use super::*;

const CAPABILITIES: &str = "message-tags batch labeled-response echo-message";

async fn lose_link(hub: &Hub) -> TestResult {
    hub.send(LinkEvent::Closed(
        crate::federation::LinkCloseReason::PeerClosed,
    ))
    .await
}

/// Brings the link back for the one connection that is open.
async fn relink(hub: &mut Hub) -> TestResult {
    hub.establish().await?;
    hub.synchronize().await?;
    hub.ack_origin().await
}

/// Waits until the edge has taken every line that `client` sent before.
async fn settle(client: &mut Client, marker: &str) -> TestResult {
    client.line(&format!("PING :{marker}")).await?;
    client.wait_for(&format!(" :{marker}")).await?;
    Ok(())
}

/// The commit of one message and the result of its request.
async fn commit_message(
    hub: &mut Hub,
    request: (&RequestHeader, &[u8]),
    sender: (UserId, (ChannelInstanceId, u64)),
    text: &str,
) -> TestResult {
    let (header, bytes) = request;
    hub.state_generation += 1;
    let generation = hub.state_generation;
    hub.event(&delivered(sender.0, sender.1, generation, text)?, None)
        .await?;
    let completion = ProjectedEvent::RequestCompleted {
        resulting_state_generation: generation,
    };
    let completion = hub.event(&completion, Some(correlation(header))).await?;
    let arm = ResultArm::Committed {
        resulting_state_generation: generation,
    };
    hub.result(header, bytes, &arm, Vec::new(), Some(completion))
        .await
}

/// How many lines name the label.
fn uses_of(client: &Client, label: &str) -> usize {
    client
        .sink
        .lines()
        .iter()
        .filter(|line| has_tag(line, "label", label))
        .count()
}

fn ends_with(answer: &[String], ending: &str) -> bool {
    answer.last().is_some_and(|line| line.ends_with(ending))
}

#[tokio::test]
async fn every_command_that_waits_is_answered_once_when_the_link_ends() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let (mut quinn, user, channel) = scripted_member(&mut hub, inbox).await?;
        request_capabilities(&mut quinn, CAPABILITIES).await?;

        quinn.line("@label=sent PRIVMSG #edge :one").await?;
        let (header, _, bytes) = hub.next_request().await?;
        quinn.line("@label=waits PRIVMSG #edge :two").await?;
        quinn.line("@label=local TIME").await?;
        quinn.line("@label=silent NOTICE #edge :three").await?;
        settle(&mut quinn, "queued").await?;
        assert!(lines_with(&quinn, "label=").is_empty());

        lose_link(&hub).await?;
        let sent = labelled_reply(&quinn, "sent").await?;
        assert!(
            ends_with(
                &sent,
                " FAIL PRIVMSG UNAVAILABLE :The outcome of the command is not known"
            ),
            "{sent:?}"
        );
        let waits = labelled_reply(&quinn, "waits").await?;
        assert!(
            ends_with(
                &waits,
                " FAIL PRIVMSG NETWORK_UNAVAILABLE :The network is unavailable"
            ),
            "{waits:?}"
        );
        let local = labelled_reply(&quinn, "local").await?;
        assert!(local.iter().any(|line| line.contains(" 391 ")), "{local:?}");
        let silent = labelled_reply(&quinn, "silent").await?;
        assert!(ends_with(&silent, " ACK"), "{silent:?}");

        // The coordinator counts the requests of a connection, so the one
        // that was on its way is sent again. What it does is told by events.
        relink(&mut hub).await?;
        let (_, _, again) = hub.next_request().await?;
        assert_eq!(again, bytes);
        commit_message(&mut hub, (&header, &bytes), (user, channel), "one").await?;
        quinn.wait_for(" PRIVMSG #edge :one").await?;
        settle(&mut quinn, "resumed").await?;

        quinn.line("@label=next PRIVMSG #edge :four").await?;
        let (next, _, next_bytes) = hub.next_request().await?;
        assert_eq!(
            next.replay_key.operation_sequence,
            header.replay_key.operation_sequence + 1
        );
        commit_message(&mut hub, (&next, &next_bytes), (user, channel), "four").await?;
        let answer = labelled_reply(&quinn, "next").await?;
        assert!(ends_with(&answer, " PRIVMSG #edge :four"), "{answer:?}");
        for label in ["sent", "waits", "local", "silent", "next"] {
            assert_eq!(uses_of(&quinn, label), 1, "{:?}", quinn.sink.lines());
        }
        assert!(
            lines_with(&quinn, " PRIVMSG #edge :one")
                .iter()
                .all(|line| !line.contains("label="))
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn an_echo_held_for_an_answer_is_sent_with_it_when_the_link_ends() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let (mut quinn, user, channel) = scripted_member(&mut hub, inbox).await?;
        request_capabilities(&mut quinn, CAPABILITIES).await?;
        quinn.line("@label=held PRIVMSG #edge :one").await?;
        hub.next_request().await?;
        hub.state_generation += 1;
        let generation = hub.state_generation;
        hub.event(&delivered(user, channel, generation, "one")?, None)
            .await?;
        assert!(lines_with(&quinn, " PRIVMSG #edge :one").is_empty());
        lose_link(&hub).await?;
        let answer = labelled_reply(&quinn, "held").await?;
        let commands: Vec<&str> = answer
            .iter()
            .filter_map(|line| untagged_fields(line).get(1).copied())
            .collect();
        assert_eq!(
            commands,
            ["BATCH", "PRIVMSG", "FAIL", "BATCH"],
            "{answer:?}"
        );
        Ok(())
    })
    .await
}

/// Only a JOIN that waits for its names ends the connection.
#[tokio::test]
async fn leaving_every_channel_does_not_end_the_connection_when_the_link_ends() -> TestResult {
    run_edge(|federation, inbox| async move {
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        let (mut quinn, _, _) = scripted_member(&mut hub, inbox).await?;
        request_capabilities(&mut quinn, CAPABILITIES).await?;
        quinn.line("@label=leave JOIN 0").await?;
        hub.next_request().await?;
        lose_link(&hub).await?;
        let answer = labelled_reply(&quinn, "leave").await?;
        assert!(
            answer
                .iter()
                .all(|line| line.contains(" FAIL JOIN UNAVAILABLE ")),
            "{answer:?}"
        );
        settle(&mut quinn, "open").await
    })
    .await
}
