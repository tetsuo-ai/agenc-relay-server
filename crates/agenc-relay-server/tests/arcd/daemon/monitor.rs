//! A client that monitors nicknames reads `730` and `731` without asking,
//! for exactly the people `MONITOR S` would show it.

use crate::support::{
    ACCOUNT_CAPS, ACCOUNT_LOGIN, ACCOUNT_PASSWORD, ArcClient, DaemonProcess, NodeFixture,
    TestResult, account_session, authenticate, joined, login_session, negotiated,
    provision_account,
};

fn on_a_node(scenario: impl FnOnce(&NodeFixture) -> TestResult) -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let outcome = scenario(&fixture);
    daemon.shut_down(&fixture, "monitoring complete")?;
    outcome
}

/// Adds nicknames nobody the client may see holds.
fn monitor(client: &mut ArcClient, nicknames: &[&str]) -> TestResult {
    client.send(&format!("MONITOR + {}", nicknames.join(",")))?;
    let answer = client.drain()?;
    assert_eq!(answer.len(), nicknames.len(), "{answer:?}");
    assert!(answer.iter().all(|line| line.contains(" 731 ")));
    Ok(())
}

/// A registered session outside every channel that monitors `nicknames`.
fn watcher(fixture: &NodeFixture, nicknames: &[&str]) -> TestResult<ArcClient> {
    let mut client = negotiated(fixture, "monitor")?;
    client.complete_registration("watcher")?;
    monitor(&mut client, nicknames)?;
    Ok(client)
}

fn online(nickname: &str) -> String {
    format!(":node.test 730 * :{nickname}")
}

fn offline(nickname: &str) -> String {
    format!(":node.test 731 * :{nickname}")
}

#[test]
fn a_watcher_hears_of_a_shared_channel_a_new_nickname_and_a_departure() -> TestResult {
    on_a_node(|fixture| {
        let (mut watcher, _) = joined(fixture, "watcher", "monitor", "#room")?;
        let (mut quiet, _) = joined(fixture, "quiet", "setname", "#room")?;
        watcher.drain()?;
        for client in [&mut watcher, &mut quiet] {
            monitor(client, &["guest", "renamed"])?;
        }
        // The guest's session alone shows them to nobody.
        let mut guest = negotiated(fixture, "setname")?;
        guest.complete_registration("guest")?;
        assert_eq!(watcher.drain()?, Vec::<String>::new());

        let prefix = guest.join("#room")?;
        let joins = format!(":{prefix} JOIN #room");
        assert_eq!(watcher.drain()?, [joins.clone(), online("guest")]);
        assert_eq!(quiet.drain()?, [joins]);

        guest.send_until("NICK renamed", " NICK ")?;
        let renames = format!(":{prefix} NICK :renamed");
        assert_eq!(
            watcher.drain()?,
            [renames.clone(), offline("guest"), online("renamed")]
        );
        assert_eq!(quiet.drain()?, [renames]);

        guest.quit("bye")?;
        let left = watcher.read_until(|line| line.contains(" 731 "))?;
        assert_eq!(left.len(), 2, "{left:?}");
        assert!(left.iter().any(|line| line.ends_with(" QUIT :bye")));
        assert_eq!(left.last(), Some(&offline("renamed")));
        assert_eq!(quiet.drain()?.len(), 1);
        Ok(())
    })
}

#[test]
fn a_watcher_hears_only_about_the_nicknames_still_on_the_list() -> TestResult {
    on_a_node(|fixture| {
        let (mut watcher, _) = joined(fixture, "watcher", "monitor", "#room")?;
        monitor(&mut watcher, &["first", "second"])?;
        watcher.send("MONITOR - first")?;
        let (_first, prefix) = joined(fixture, "first", "setname", "#room")?;
        assert_eq!(watcher.drain()?, [format!(":{prefix} JOIN #room")]);
        let (mut second, prefix) = joined(fixture, "second", "setname", "#room")?;
        assert_eq!(
            watcher.drain()?,
            [format!(":{prefix} JOIN #room"), online("second")]
        );
        watcher.send("MONITOR C")?;
        assert_eq!(watcher.drain()?, Vec::<String>::new());
        second.send_until("PART #room", " PART ")?;
        assert_eq!(watcher.drain()?, [format!(":{prefix} PART #room")]);
        Ok(())
    })
}

#[test]
fn somebody_who_hides_is_never_reported() -> TestResult {
    on_a_node(|fixture| {
        let mut watcher = watcher(fixture, &["hidden", "elsewhere"])?;
        let (mut hidden, account_id) = account_session(fixture, "hidden", ACCOUNT_LOGIN)?;
        hidden.send_until("NICK elsewhere", " NICK ")?;
        hidden.quit("unseen")?;
        assert_eq!(watcher.drain()?, Vec::<String>::new());

        // Whoever shows themselves is reported from then on until they hide.
        let mut hidden = login_session(fixture, "hidden", ACCOUNT_LOGIN, account_id)?;
        for (policy, report) in [("PUBLIC", online("hidden")), ("PRIVATE", offline("hidden"))] {
            hidden.send_until(&format!("ACCT PRESENCE {policy}"), " ACCT UPDATED ")?;
            assert_eq!(watcher.drain()?, [report]);
        }
        hidden.quit("unseen")?;
        assert_eq!(watcher.drain()?, Vec::<String>::new());
        Ok(())
    })
}

#[test]
fn contacts_hear_of_each_other_while_both_want_it() -> TestResult {
    on_a_node(|fixture| {
        let (mut friend, friend_id) = account_session(fixture, "friend", ACCOUNT_LOGIN)?;
        let login = "watching-account";
        let watcher_id = provision_account(fixture, login)?;
        let mut watcher = negotiated(fixture, &format!("{ACCOUNT_CAPS} monitor"))?;
        authenticate(&mut watcher, fixture, login, ACCOUNT_PASSWORD, watcher_id)?;
        watcher.complete_registration("watcher")?;
        monitor(&mut watcher, &["friend"])?;

        let add = format!("ACCT CONTACT ADD {}", friend_id.to_text());
        watcher.send_until(&add, " ACCT UPDATED ")?;
        assert_eq!(watcher.drain()?, Vec::<String>::new());
        for (change, report) in [("ADD", online("friend")), ("REMOVE", offline("friend"))] {
            let command = format!("ACCT CONTACT {change} {}", watcher_id.to_text());
            friend.send_until(&command, " ACCT UPDATED ")?;
            assert_eq!(watcher.drain()?, [report]);
        }
        Ok(())
    })
}
