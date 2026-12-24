//! The coordinator goes away while a client of an edge waits for it.

use crate::support::{LABEL_CAPS, Member, TestResult, joined, negotiated, run_network};

#[test]
fn commands_that_wait_for_a_lost_coordinator_are_answered_once() -> TestResult {
    run_network(|network, nodes| {
        let mut client = negotiated(&network.edge_a, LABEL_CAPS)?;
        client.complete_registration("alice")?;
        client.exchange("setup", "JOIN #room")?;
        let coordinator = nodes.daemon(Member::Coordinator);
        coordinator.pause()?;
        client.send_labelled("sent", "PRIVMSG #room :Hello")?;
        client.send_labelled("waits", "TOPIC #room")?;
        client.send_labelled("local", "TIME")?;
        client.send_labelled("silent", "NOTICE #room :Hello")?;
        client.send_labelled("ping", "PING :taken")?;
        client.read_answers(&["ping"])?;

        coordinator.kill()?;
        let answers = client.read_answers(&["sent", "waits", "local", "silent"])?;
        for (label, text) in [
            ("sent", " FAIL PRIVMSG UNAVAILABLE "),
            ("waits", " FAIL TOPIC NETWORK_UNAVAILABLE "),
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
                .contains(" FAIL PRIVMSG NETWORK_UNAVAILABLE "),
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
        let mut sender = negotiated(&network.edge_a, LABEL_CAPS)?;
        sender.complete_registration("alice")?;
        sender.exchange("setup", "JOIN #room")?;
        nodes.daemon(Member::Coordinator).pause()?;
        sender.send_labelled("sent", "PRIVMSG #room :sent")?;
        sender.send_labelled("waits", "PRIVMSG #room :waits")?;
        sender.send_labelled("ping", "PING :taken")?;
        sender.read_answers(&["ping"])?;
        nodes.daemon(Member::Coordinator).kill()?;
        let answers = sender.read_answers(&["sent", "waits"])?;
        for (label, code) in [
            ("sent", " UNAVAILABLE "),
            ("waits", " NETWORK_UNAVAILABLE "),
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
