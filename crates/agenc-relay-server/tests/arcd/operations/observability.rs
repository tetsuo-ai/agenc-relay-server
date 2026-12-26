//! The statistics and the structured log every node of a network offers.

use std::fs::{self, DirBuilder};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::time::{SystemTime, UNIX_EPOCH};

use agenc_relay_admin::StatsSelector;
use agenc_relay_config::LimitKey;
use agenc_relay_runtime::observe::events::LogEventCode;
use agenc_relay_runtime::observe::log::{SECONDS_PER_HOUR, log_directory};

use super::{login_works, seed_state};
use crate::support::{
    AdminClient, Member, NodeFixture, TestResult, account_session, connect_https, connect_tcp,
    register_when_available, run_network, start_node,
};

/// Every STATS selector answers with exactly its declared fields, on a
/// coordinator and on an edge.
#[test]
fn every_selector_reports_its_declared_fields() -> TestResult {
    run_network(|network, _nodes| {
        let account = seed_state(network)?;
        login_works(&network.edge_b, account, "observer")?;
        for member in Member::ALL {
            let mut admin = AdminClient::connect(network.node(member))?;
            for selector in StatsSelector::ALL {
                let names = admin
                    .stats(selector.as_str())?
                    .into_iter()
                    .map(|(name, _)| name)
                    .collect::<Vec<_>>();
                assert_eq!(names, selector.fields(), "{member:?} {}", selector.as_str());
            }
        }
        Ok(())
    })
}

#[test]
fn every_relay_counts_its_own_clients_and_links() -> TestResult {
    run_network(|network, _nodes| {
        let (_member, _) = account_session(&network.edge_a, "member", "account-of-a-member")?;
        let _guest = register_when_available(&network.edge_a, "guest")?;
        for (member, clients, logged_in, links) in [
            (Member::EdgeA, 2, 1, 1),
            (Member::EdgeB, 0, 0, 1),
            (Member::Coordinator, 0, 0, 2),
        ] {
            let node = network.node(member);
            let limits = node.load_config()?.limits.values;
            let queue = limits.get(LimitKey::FederationOutputBytes);
            let mut operator = AdminClient::connect(node)?;
            let mut figures = operator.stats("RUNTIME")?;
            figures.extend(operator.stats("QUEUES")?);
            for (name, value) in [
                ("registered_sessions", clients),
                ("authenticated_sessions", logged_in),
                ("federation_queue_capacity_bytes", links * queue),
            ] {
                let expected = (name.to_owned(), value);
                assert!(figures.contains(&expected), "{member:?}: {figures:?}");
            }
        }
        Ok(())
    })
}

#[test]
fn the_log_tells_another_protocol_from_a_broken_handshake() -> TestResult {
    let node = NodeFixture::standalone()?;
    let mut daemon = start_node(&node)?;
    assert!(connect_https(&node, node.public_address).is_err());
    let mut stranger = connect_tcp(node.public_address)?;
    stranger.write_all(b"GET / HTTP/1.1\r\n\r\n")?;
    stranger.read_to_end(&mut Vec::new())?;
    daemon.shut_down(&node, "tested")?;
    let log = node.log_text();
    for event in ["alpn_rejected", "tls_handshake_failed"] {
        assert_eq!(log.matches(&format!("event={event} ")).count(), 1, "{log}");
    }
    Ok(())
}

/// After the command `DIE` the service starts a relay again that has not ended well.
#[test]
fn a_relay_that_could_not_write_its_log_for_a_while_ends_well() -> TestResult {
    let node = NodeFixture::standalone()?;
    let logs = log_directory(&node.data_dir);
    let hour = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() / SECONDS_PER_HOUR;
    let in_the_way = [hour, hour + 1].map(|hour| logs.join(format!("arcd-{hour}.log")));
    let mut private = DirBuilder::new();
    private.recursive(true).mode(0o700);
    for path in &in_the_way {
        private.create(path)?;
    }
    let mut daemon = start_node(&node)?;
    let mut operator = AdminClient::connect(&node)?;
    for path in &in_the_way {
        fs::remove_dir(path)?;
    }
    operator.run("DIE tested")?;
    assert!(daemon.wait()?.success());
    let log = node.log_text();
    assert!(!log.contains("event=process_started "), "{log}");
    assert_eq!(log.matches("event=log_dropped ").count(), 1, "{log}");
    Ok(())
}

#[test]
fn a_link_that_ends_with_an_orderly_stop_is_no_error() -> TestResult {
    run_network(|network, nodes| {
        nodes.stop_all()?;
        for edge in [Member::EdgeA, Member::EdgeB] {
            let log = network.node(edge).log_text();
            let ends: Vec<_> = log
                .lines()
                .filter(|line| line.starts_with("event=federation_link_closed "))
                .collect();
            let is_cancelled =
                |end: &&str| end.contains(" severity=info ") && end.contains(" reason=cancelled ");
            assert!(ends.len() == 1 && ends.iter().all(is_cancelled), "{log}");
        }
        Ok(())
    })
}

/// Every log line names a registered event, its severity and its time.
#[test]
fn every_log_line_names_a_registered_event() -> TestResult {
    run_network(|network, nodes| {
        let account = seed_state(network)?;
        login_works(&network.edge_b, account, "observer")?;
        nodes.stop_all()?;
        for member in Member::ALL {
            let text = network.node(member).log_text();
            assert!(!text.is_empty(), "{member:?}");
            for line in text.lines() {
                let event = line
                    .split_ascii_whitespace()
                    .find_map(|field| field.strip_prefix("event="));
                assert!(
                    LogEventCode::ALL
                        .iter()
                        .any(|code| Some(code.label()) == event)
                        && line.contains(" severity=")
                        && line.contains(" utc="),
                    "{line}"
                );
            }
        }
        Ok(())
    })
}
