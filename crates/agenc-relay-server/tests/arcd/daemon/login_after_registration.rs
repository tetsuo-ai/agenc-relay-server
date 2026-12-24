//! A guest that logs in after registration reads its `903` and then the later
//! `900`, whose mask is its own prefix and whose label is the account's
//! public label; every channel peer that negotiated `account-notify` reads
//! `ACCOUNT <label>` from it, and a peer that did not reads nothing. A
//! reauthentication to the same account repeats the `900` and names nothing
//! to the peers, and a logout still names `ACCOUNT *` to them and answers the
//! client with nothing.

use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, DaemonProcess, NodeFixture, TestResult, assert_contains,
    authenticate, joined, negotiated, provision_account,
};

#[test]
fn a_login_after_registration_follows_903_with_900_and_names_the_account() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let account_id = provision_account(&fixture, ACCOUNT_LOGIN)?;
    // A session that already holds the account gives it a public label.
    let mut holder = negotiated(&fixture, "sasl standard-replies agenc.ag/account-controls")?;
    authenticate(
        &mut holder,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    holder.complete_registration("holder")?;
    let labeled = holder.send_until("ACCT LABEL Kestrel", " NOTE ACCT UPDATED ")?;
    assert_contains(&labeled, " NOTE ACCT UPDATED ")?;

    let (mut notified, _) = joined(&fixture, "notified", "account-notify", "#login")?;
    let (mut quiet, _) = joined(&fixture, "quiet", "standard-replies", "#login")?;
    let (mut guest, prefix) = joined(&fixture, "guest", "sasl", "#login")?;
    for client in [&mut notified, &mut quiet, &mut guest] {
        client.drain()?;
    }

    // The login: chunks and 903, then 900 naming the session and the label.
    authenticate(
        &mut guest,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    let logged_in = format!(":node.test 900 guest {prefix} Kestrel :You are now logged in");
    assert_eq!(guest.account_state.as_deref(), Some(logged_in.as_str()));
    assert_eq!(notified.drain()?, [format!(":{prefix} ACCOUNT Kestrel")]);
    assert_eq!(quiet.drain()?, Vec::<String>::new());
    // The guest did not negotiate account-notify: nothing follows its 900.
    assert_eq!(guest.drain()?, Vec::<String>::new());

    // A reauthentication repeats the 900 and changes nothing public.
    guest.account_state = None;
    authenticate(
        &mut guest,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    assert_eq!(guest.account_state.as_deref(), Some(logged_in.as_str()));
    assert_eq!(notified.drain()?, Vec::<String>::new());

    // The logout is unchanged: its notify peers read ACCOUNT *, and the
    // client itself reads nothing.
    guest.send("AUTHENTICATE *")?;
    assert_eq!(guest.drain()?, Vec::<String>::new());
    assert_eq!(notified.drain()?, [format!(":{prefix} ACCOUNT *")]);
    assert_eq!(quiet.drain()?, Vec::<String>::new());

    daemon.shut_down(&fixture, "login after registration complete")?;
    Ok(())
}
