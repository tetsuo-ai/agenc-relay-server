//! Channel keys that clients of several nodes try at the same time.

use crate::support::{LABEL_CAPS, TestResult, joined, negotiated, run_network};

#[test]
fn clients_of_every_node_try_a_key_at_the_same_time() -> TestResult {
    run_network(|network, _nodes| {
        let (mut owner, _) = joined(&network.coordinator, "owner", "batch", "#locked")?;
        owner.send_until("MODE #locked +k secretkey", " MODE ")?;
        let mut clients = Vec::new();
        for (node, nickname) in [
            (&network.edge_a, "anna"),
            (&network.edge_b, "bert"),
            (&network.coordinator, "carl"),
        ] {
            let mut client = negotiated(node, LABEL_CAPS)?;
            client.complete_registration(nickname)?;
            clients.push(client);
        }
        for (label, key, numeric) in [
            ("wrong", "wrongkey", " 475 "),
            ("right", "secretkey", " 366 "),
        ] {
            for client in &mut clients {
                client.send_labelled(label, &format!("JOIN #locked {key}"))?;
            }
            for client in &mut clients {
                let answers = client.read_answers(&[label])?;
                assert!(answers.to(label)?.contains(numeric), "{answers:?}");
            }
        }
        Ok(())
    })
}
