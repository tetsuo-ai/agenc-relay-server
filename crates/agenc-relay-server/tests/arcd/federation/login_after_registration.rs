//! A guest that logs in after registration on a federated network reads its
//! `903` and then the `900` naming its own prefix and the account's public
//! label; a channel peer that negotiated `account-notify` on the guest's own
//! node reads `ACCOUNT <label>` from it, and so does one on the coordinator
//! when an edge homes the guest, while a peer without the capability reads
//! nothing. A same-account reauthentication repeats the `900` alone. The
//! guests share their channel with a member another node homes, so each
//! login recomputes memberships the coordinator projects to that node, and
//! the channel keeps carrying messages afterwards.

use agenc_relay_types::AccountId;

use crate::support::{
    ACCOUNT_PASSWORD, ArcClient, Network, TestResult, assert_contains, authenticate, failure,
    joined, negotiated, provision_account, run_network,
};

const LOGIN: &str = "edge-login-account";

/// The next line containing `needle`, which must be the only line read.
fn next_line(client: &mut ArcClient, needle: &str) -> TestResult<String> {
    let lines = client.read_until(|line| line.contains(needle))?;
    match lines.as_slice() {
        [line] => Ok(line.clone()),
        _ => Err(failure(format!(
            "expected one {needle:?} line, read {lines:?}"
        ))),
    }
}

/// Creates the account on edge A and gives it the public label `Kestrel`
/// through a session that already holds it, which stays open.
fn labeled_account(network: &Network) -> TestResult<(AccountId, ArcClient)> {
    let account_id = provision_account(&network.edge_a, LOGIN)?;
    let mut holder = negotiated(
        &network.edge_a,
        "sasl standard-replies agenc.ag/account-controls",
    )?;
    authenticate(
        &mut holder,
        &network.edge_a,
        LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    holder.complete_registration("holder")?;
    let labeled = holder.send_until("ACCT LABEL Kestrel", " NOTE ACCT UPDATED ")?;
    assert_contains(&labeled, " NOTE ACCT UPDATED ")?;
    Ok((account_id, holder))
}

#[test]
fn an_edge_login_after_registration_sends_900_and_names_the_account() -> TestResult {
    run_network(|network, _nodes| edge_login(network))
}

fn edge_login(network: &Network) -> TestResult {
    // Every connection stays open until the scenario ends.
    let (account_id, holder) = labeled_account(network)?;
    let (mut local, _) = joined(&network.edge_a, "local", "account-notify", "#login")?;
    let (mut quiet, _) = joined(&network.edge_a, "quiet", "standard-replies", "#login")?;
    let (mut core, _) = joined(&network.coordinator, "core", "account-notify", "#login")?;
    let (mut remote, _) = joined(&network.edge_b, "remote", "account-notify", "#login")?;
    let (mut guest, prefix) = joined(&network.edge_a, "guest", "sasl account-notify", "#login")?;
    for client in [&mut local, &mut quiet, &mut core, &mut remote, &mut guest] {
        client.drain()?;
    }

    // The login: the response chunks and 903, then the 900 naming the
    // guest's own prefix and the account's label.
    authenticate(
        &mut guest,
        &network.edge_a,
        LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    let logged_in = format!(":edge-a.test 900 guest {prefix} Kestrel :You are now logged in");
    assert_eq!(guest.account_state.as_deref(), Some(logged_in.as_str()));
    // The account-notify members of the guest's edge, the guest included,
    // and of the coordinator learn the account.
    let named = format!(":{prefix} ACCOUNT Kestrel");
    for client in [&mut guest, &mut local, &mut core] {
        assert_eq!(next_line(client, " ACCOUNT ")?, named);
    }
    // The quiet member shares the local member's edge and its fanout.
    assert_eq!(quiet.drain()?, Vec::<String>::new());
    // Edge B applied the recomputed membership: the channel still carries
    // the logged-in guest's messages to it. Its member negotiated
    // account-notify, yet this PRIVMSG, projected after the login, is the
    // only line it reads: an edge renders no `ACCOUNT` (nor `NICK`, `AWAY`
    // or `SETNAME`) for a session another node homes, a recorded limitation.
    guest.send("PRIVMSG #login :logged in")?;
    let said = format!(":{prefix} PRIVMSG #login :logged in");
    for client in [&mut remote, &mut core, &mut local, &mut quiet] {
        assert_eq!(next_line(client, " PRIVMSG ")?, said);
    }

    // A reauthentication repeats the 900 and names nothing.
    guest.account_state = None;
    authenticate(
        &mut guest,
        &network.edge_a,
        LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    assert_eq!(guest.account_state.as_deref(), Some(logged_in.as_str()));
    for client in [&mut guest, &mut local, &mut quiet, &mut core] {
        assert_eq!(client.drain()?, Vec::<String>::new());
    }
    drop((holder, remote));
    Ok(())
}

#[test]
fn a_coordinator_login_after_registration_sends_900_and_names_the_account() -> TestResult {
    run_network(|network, _nodes| coordinator_login(network))
}

fn coordinator_login(network: &Network) -> TestResult {
    let (account_id, holder) = labeled_account(network)?;
    let (mut local, _) = joined(&network.coordinator, "local", "account-notify", "#core")?;
    let (mut member, _) = joined(&network.edge_b, "member", "account-notify", "#core")?;
    let (mut guest, prefix) = joined(&network.coordinator, "guest", "sasl", "#core")?;
    for client in [&mut local, &mut member, &mut guest] {
        client.drain()?;
    }
    authenticate(
        &mut guest,
        &network.coordinator,
        LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    assert_eq!(
        guest.account_state.as_deref(),
        Some(format!(":core.test 900 guest {prefix} Kestrel :You are now logged in").as_str())
    );
    assert_eq!(
        next_line(&mut local, " ACCOUNT ")?,
        format!(":{prefix} ACCOUNT Kestrel")
    );
    // The guest did not negotiate account-notify: nothing follows its 900.
    assert_eq!(guest.drain()?, Vec::<String>::new());
    // Edge B applied the recomputed membership of its channel. Its member
    // negotiated account-notify, yet this PRIVMSG is the only line it reads:
    // an edge renders no `ACCOUNT` for a session another node homes.
    guest.send("PRIVMSG #core :logged in")?;
    assert_eq!(
        next_line(&mut member, " PRIVMSG ")?,
        format!(":{prefix} PRIVMSG #core :logged in")
    );
    drop((holder, local));
    Ok(())
}
