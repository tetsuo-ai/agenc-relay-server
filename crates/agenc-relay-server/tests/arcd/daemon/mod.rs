//! One node on its own: its configuration, its transports, and everything a
//! guest, an account and an operator can do there.

mod account_edges;
mod account_settings;
mod cloak_spelling;
mod configuration;
mod display_name_preparation;
mod history;
mod idle_capacity;
mod invite_notify;
mod lifecycle;
mod local_join;
mod login_after_registration;
mod monitor;
mod pipelined_commands;
mod preauth_budget;
mod profile_matrix;
mod runtime_regressions;
mod service_user;
mod transcript;
mod welcome_burst;
mod wss;

use agenc_relay_types::AccountId;

use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, ArcClient, NodeFixture, REPLACEMENT_PASSWORD, TestResult,
    authenticate, provision_account, replace_credential,
};

/// Logs in to `account_id` with the replaced password and registers as
/// `nickname`.
fn connect_registered_account(
    fixture: &NodeFixture,
    nickname: &str,
    account_id: AccountId,
) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    authenticate(
        &mut client,
        fixture,
        ACCOUNT_LOGIN,
        REPLACEMENT_PASSWORD,
        account_id,
    )?;
    client.complete_registration(nickname)?;
    Ok(client)
}

/// Creates an account, replaces its password in a registered session, which
/// ends that session, and returns a new session of it, `AccountLive`.
fn exercise_account_client(fixture: &NodeFixture) -> TestResult<(ArcClient, AccountId)> {
    let account_id = provision_account(fixture, ACCOUNT_LOGIN)?;
    let mut client = ArcClient::connect(fixture)?;
    client.negotiate_sasl()?;
    authenticate(
        &mut client,
        fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    client.complete_registration("AccountSeed")?;
    replace_credential(&mut client, fixture, account_id)?;
    client.expect_closed_without_output()?;

    let client = connect_registered_account(fixture, "AccountLive", account_id)?;
    Ok((client, account_id))
}

/// Registers a guest as `nickname` on a new connection that negotiated the
/// capabilities a full client uses.
fn connect_registered_guest(fixture: &NodeFixture, nickname: &str) -> TestResult<ArcClient> {
    let mut client = ArcClient::connect(fixture)?;
    client.capabilities()?;
    client.request_capabilities("account-notify account-tag away-notify batch cap-notify echo-message labeled-response message-ids message-tags server-time setname standard-replies agenc.ag/account-controls agenc.ag/channel-controls")?;
    client.complete_registration(nickname)?;
    Ok(client)
}
