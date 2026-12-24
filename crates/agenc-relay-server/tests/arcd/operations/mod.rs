//! What an operator does to a running network: backup, restore, key
//! rotation, account deletion, provisioning and observation.

mod deletion;
mod exposure;
mod key_rotation;
mod login_index;
mod observability;
mod provisioning;
mod restore;

use agenc_relay_types::AccountId;

use crate::support::{
    ArcClient, Network, NodeFixture, TestResult, account_session, assert_contains,
    login_when_available,
};

/// The account every operation must leave usable.
const LOGIN: &str = "operated-account";
const CHANNEL: &str = "#operated";
const TOPIC: &str = "a topic that survives the operation";

/// Creates the account and registers its channel before setting the topic,
/// so both outlive the session that made them.
fn seed_state(network: &Network) -> TestResult<AccountId> {
    let (mut client, account) = account_session(&network.edge_a, "seeder", LOGIN)?;
    client.join(CHANNEL)?;
    client.send_until(
        &format!("CHANCTL REGISTER {CHANNEL}"),
        &format!(" NOTE CHANCTL UPDATED {CHANNEL} "),
    )?;
    let topic = format!("TOPIC {CHANNEL} :{TOPIC}");
    client.send_until(&topic, &topic)?;
    client.quit("seeded")?;
    Ok(account)
}

/// Logs in to the seeded account, joins its channel and requires the topic.
fn login_and_read_topic(
    fixture: &NodeFixture,
    account: AccountId,
    nickname: &str,
) -> TestResult<ArcClient> {
    let mut client = login_when_available(fixture, account, nickname, LOGIN)?;
    client.join(CHANNEL)?;
    client.send(&format!("TOPIC {CHANNEL}"))?;
    let topic = client.read_until(|line| {
        line.contains(" 333 ") || line.contains(" 331 ") || line.contains(" FAIL TOPIC ")
    })?;
    assert_contains(&topic, &format!(" 332 {nickname} {CHANNEL} :{TOPIC}"))?;
    Ok(client)
}

/// Requires that the seeded account still logs in.
fn login_works(fixture: &NodeFixture, account: AccountId, nickname: &str) -> TestResult {
    login_when_available(fixture, account, nickname, LOGIN)?.quit("checked")
}
