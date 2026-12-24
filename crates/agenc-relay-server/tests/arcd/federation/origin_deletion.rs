//! Each origin deletion of an edge names the generation the coordinator holds
//! and the edge's next unused sequence under it. Guests and clients
//! authenticated as one account register on edge A and end their
//! connections, which deletes their origins; the coordinator accepts every
//! deletion.

use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_types::AccountId;

use crate::support::{
    ACCOUNT_PASSWORD, ArcClient, NodeFixture, TestResult, authenticate, failure, links_established,
    provision_account, run_network,
};

const WELCOMED_GUESTS: u32 = 24;
const WELCOMED_STEP: Duration = Duration::from_micros(250);
const ANSWERED_GUESTS: u32 = 48;
/// Each authenticated client spends one OPAQUE attempt of the account's
/// burst of five.
const LOGINS: u32 = 4;
const LOGIN_STEP: Duration = Duration::from_millis(2);
/// New direct connections are admitted at 16 a second after a burst of 64
/// from the shared loopback prefix; the guests stay under that rate.
const GUEST_PACE: Duration = Duration::from_millis(70);
const LOGIN: &str = "origin-deletion-account";

/// A guest registers on `fixture`, asks the edge for TIME when `time` is
/// set, and ends its connection.
fn guest_leaves(fixture: &NodeFixture, nickname: &str, time: bool, delay: Duration) -> TestResult {
    let started = Instant::now();
    let mut client = ArcClient::connect(fixture)?;
    client.send(&format!("NICK {nickname}"))?;
    client.send(&format!("USER {nickname} 0 * :Origin Deletion"))?;
    let _welcome = client.read_until(|line| line.contains(&format!(" 001 {nickname} ")))?;
    if time {
        client.send("TIME")?;
        let _answer = client.read_until(|line| line.contains(&format!(" 391 {nickname} ")))?;
    }
    thread::sleep(delay);
    drop(client);
    if let Some(rest) = GUEST_PACE.checked_sub(started.elapsed()) {
        thread::sleep(rest);
    }
    Ok(())
}

/// A client authenticates on `fixture` with SASL before registration,
/// registers, and ends its connection.
fn login_leaves(
    fixture: &NodeFixture,
    nickname: &str,
    account_id: AccountId,
    delay: Duration,
) -> TestResult {
    let mut client = ArcClient::connect(fixture)?;
    client.send("CAP LS 302")?;
    let _advertised =
        client.read_until(|line| line.contains(" CAP * LS ") && !line.contains(" CAP * LS * :"))?;
    let _acknowledged = client.send_until("CAP REQ :sasl", " CAP * ")?;
    authenticate(&mut client, fixture, LOGIN, ACCOUNT_PASSWORD, account_id)?;
    client.send(&format!("NICK {nickname}"))?;
    client.send(&format!("USER {nickname} 0 * :Origin Deletion"))?;
    client.send("CAP END")?;
    client.drain()?;
    thread::sleep(delay);
    drop(client);
    Ok(())
}

fn step_delay(step: Duration, index: u32) -> TestResult<Duration> {
    step.checked_mul(index)
        .ok_or_else(|| failure("step delay overflow"))
}

#[test]
fn origin_deletions_name_the_generation_the_coordinator_holds() -> TestResult {
    run_network(|network, _nodes| {
        let edge = &network.edge_a;
        let established = links_established(edge);
        let account = provision_account(edge, LOGIN)?;
        for index in 0..WELCOMED_GUESTS {
            let delay = step_delay(WELCOMED_STEP, index)?;
            guest_leaves(edge, &format!("welcomed{index}"), false, delay)?;
        }
        for index in 0..ANSWERED_GUESTS {
            guest_leaves(edge, &format!("answered{index}"), true, Duration::ZERO)?;
        }
        for index in 0..LOGINS {
            let delay = step_delay(LOGIN_STEP, index)?;
            login_leaves(edge, &format!("member{index}"), account, delay)?;
        }
        provision_account(edge, "origin-deletion-next")?;
        assert!(
            !network
                .coordinator
                .log_text()
                .contains("event=federation_link_closed")
        );
        assert_eq!(links_established(edge), established);
        Ok(())
    })
}
