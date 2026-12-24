//! A coordinator and two edges over mutual TLS: shared channels, accounts
//! across nodes, partitions, restarts and cut links.

mod account_settings;
mod channel_keys;
mod channels;
mod credential_replacement;
mod information;
mod invite_notify;
mod labeled_responses;
mod link_faults;
mod login_after_registration;
mod monitor;
mod negotiated_join;
mod origin_deletion;
mod origin_journal;
mod relay;
mod session_changes;
mod welcome_burst;

use std::thread;
use std::time::{Duration, Instant};

use crate::support::{ArcClient, NETWORK_WAIT, TestResult, failure};

/// Sends channel messages until the edge reports the network unavailable;
/// a message sent before the edge noticed the loss may still be refused
/// only on the next attempt.
fn wait_for_partition(client: &mut ArcClient) -> TestResult<Vec<String>> {
    let deadline = Instant::now() + NETWORK_WAIT;
    loop {
        client.send("PRIVMSG #fed :are you there")?;
        client.send("PING :partition")?;
        let lines = client.read_until(|line| line.contains("PONG"))?;
        if lines
            .iter()
            .any(|line| line.contains("NETWORK_UNAVAILABLE"))
        {
            return Ok(lines);
        }
        if Instant::now() >= deadline {
            return Err(failure(format!(
                "edge never reported the partition: {lines:?}"
            )));
        }
        thread::sleep(Duration::from_millis(250));
    }
}
