//! The coordinator goes away while a client of an edge waits for it.

use crate::support::{
    AdminClient, LABEL_CAPS, Member, NodeFixture, TestResult, joined, run_network, wait_until,
};

/// Waits until the edge has asked the coordinator something. What the client sends after that
/// waits for the answer.
fn wait_for_question(edge: &NodeFixture) -> TestResult {
    wait_until("the edge has asked the coordinator", || {
        let figures = AdminClient::connect(edge)?.stats("FEDERATION")?;
        let is_open = |(name, count): &(String, u64)| name == "base_outbox_objects" && *count > 0;
        Ok(figures.iter().any(is_open))
    })
}

#[test]
fn commands_that_wait_for_a_lost_coordinator_are_answered_once() -> TestResult {
    run_network(|network, nodes| {
        let (mut client, _) = joined(&network.edge_a, "alice", LABEL_CAPS, "#room")?;
        let coordinator = nodes.daemon(Member::Coordinator);
        coordinator.pause()?;
        client.send_labelled("sent", "PRIVMSG #room :Hello")?;
        client.send_labelled("waits", "TOPIC #room")?;
        client.send_labelled("local", "TIME")?;
        client.send_labelled("silent", "NOTICE #room :Hello")?;
        wait_for_question(&network.edge_a)?;

        coordinator.kill()?;
        let answers = client.read_answers(&["sent", "waits", "local", "silent"])?;
        for (label, text) in [
            ("sent", " NOTICE alice :PRIVMSG: The outcome of "),
            ("waits", " 263 alice TOPIC :The network is unavailable"),
            ("local", " 391 alice "),
            ("silent", " ACK"),
        ] {
            assert!(answers.to(label)?.contains(text), "{label}: {answers:?}");
        }
        assert!(answers.others.is_empty(), "{answers:?}");
        let after = client.exchange("after", "PRIVMSG #room :Hello")?;
        assert!(
            after
                .to("after")?
                .contains(" 263 alice PRIVMSG :The network is unavailable"),
            "{after:?}"
        );
        Ok(())
    })
}

/// The coordinator dies before it sees the message, so the edge sends it to
/// the next one.
#[test]
fn a_message_of_unknown_outcome_arrives_once_and_gets_no_second_answer() -> TestResult {
    run_network(|network, nodes| {
        let (mut reader, _) = joined(&network.edge_b, "bob", "batch", "#room")?;
        let capabilities = format!("{LABEL_CAPS} standard-replies");
        let (mut sender, _) = joined(&network.edge_a, "alice", &capabilities, "#room")?;
        nodes.daemon(Member::Coordinator).pause()?;
        sender.send_labelled("sent", "PRIVMSG #room :sent")?;
        sender.send_labelled("waits", "PRIVMSG #room :waits")?;
        wait_for_question(&network.edge_a)?;
        nodes.daemon(Member::Coordinator).kill()?;
        let answers = sender.read_answers(&["sent", "waits"])?;
        for (label, code) in [
            ("sent", " FAIL PRIVMSG UNAVAILABLE "),
            ("waits", " FAIL PRIVMSG NETWORK_UNAVAILABLE "),
        ] {
            assert!(answers.to(label)?.contains(code), "{answers:?}");
        }

        nodes.start_member(network, Member::Coordinator)?;
        let later = sender.exchange("later", "PRIVMSG #room :later")?;
        assert!(later.to("later")?.is_acknowledgement(), "{later:?}");
        let heard = reader.read_until(|line| line.ends_with(" :later"))?;
        let messages: Vec<&str> = heard
            .iter()
            .filter_map(|line| line.split_once(" PRIVMSG #room :"))
            .map(|(_, text)| text)
            .collect();
        assert_eq!(messages, ["sent", "later"]);
        Ok(())
    })
}
