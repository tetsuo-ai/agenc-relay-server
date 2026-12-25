//! What people do with their accounts: on the node that has them, and on an edge that asks its
//! coordinator.

mod creation;
mod devices;
mod moderation;
mod outages;
mod passwords;
mod settings;

use agenc_relay_auth::AccountAnswer;

use crate::support::{
    ACCOUNT_LOGIN, ArcClient, NodeFixture, PasswordAction, TestResult, assert_contains, negotiated,
};

/// Proves a password on a connection of its own and does `action` then.
fn prove(
    node: &NodeFixture,
    password: &str,
    action: PasswordAction<'_>,
) -> TestResult<(ArcClient, AccountAnswer)> {
    let mut client = negotiated(node, "sasl")?;
    let answer = client.prove(node, (ACCOUNT_LOGIN, password), action)?;
    Ok((client, answer))
}

fn is_refused(node: &NodeFixture, password: &str) -> TestResult<bool> {
    let (_client, answer) = prove(node, password, PasswordAction::OpenSession)?;
    Ok(matches!(answer, AccountAnswer::LoginRefused))
}

/// Requires that the relay ends every one of `sessions` for this `reason`.
fn expect_ended(sessions: &mut [ArcClient], reason: &str) -> TestResult {
    for session in sessions {
        assert_contains(&session.shutdown_lines()?, &format!(" ERROR :{reason}"))?;
    }
    Ok(())
}
