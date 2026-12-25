//! What an account has decided about itself, and the lists that it keeps.

use agenc_relay_types::{AccountId, AccountRandomId};

use crate::support::{
    ArcClient, TestResult, account_session, login_session, on_a_node_and_on_an_edge,
};

const LOGIN: &str = "settings-account";

/// What `ACCT SETTINGS` answers.
fn settings(session: &mut ArcClient) -> TestResult<Vec<String>> {
    let answers = session.exchange("settings", "ACCT SETTINGS")?;
    let lines = answers.to("settings")?.lines.iter();
    let notes = lines.filter_map(|line| Some(line.split_once(" NOTE ACCT ")?.1.to_owned()));
    Ok(notes.collect())
}

fn change(session: &mut ArcClient, command: &str) -> TestResult {
    let answers = session.exchange("change", command)?;
    let updated = " NOTE ACCT UPDATED :Account setting updated";
    let is_updated = answers.to("change")?.contains(updated);
    assert!(is_updated, "{command}: {answers:?}");
    Ok(())
}

#[test]
fn all_sessions_of_an_account_read_the_same_settings() -> TestResult {
    on_a_node_and_on_an_edge(|place| {
        let (mut client, account) = account_session(place.here, "keeper", LOGIN)?;
        let mut other = login_session(place.elsewhere, "other", LOGIN, account)?;
        let fresh = "SETTINGS * PRIVATE DENY ALLOW :Account settings";
        assert_eq!(settings(&mut client)?, [fresh]);

        let friend = AccountId::from_random(AccountRandomId::from_bytes([1; 16])).to_text();
        for command in [
            "ACCT LABEL Kestrel",
            "ACCT PRESENCE PUBLIC",
            "ACCT GUEST-DM ALLOW",
            "ACCT DIRECT-MESSAGES CONTACTS",
            "ACCT NICK RESERVE Zeta",
            "ACCT NICK RESERVE alpha",
            &format!("ACCT CONTACT ADD {friend}"),
        ] {
            change(&mut client, command)?;
        }
        let changed = [
            "SETTINGS Kestrel PUBLIC ALLOW CONTACTS :Account settings",
            "NICKNAME alpha :Reserved nickname",
            "NICKNAME Zeta :Reserved nickname",
            &format!("CONTACT {friend} :Contact"),
        ];
        assert_eq!(settings(&mut client)?, changed);
        assert_eq!(settings(&mut other)?, changed);

        for command in [
            "ACCT LABEL *",
            "ACCT NICK RELEASE Zeta",
            &format!("ACCT CONTACT REMOVE {friend}"),
        ] {
            change(&mut other, command)?;
        }
        let removed = [
            "SETTINGS * PUBLIC ALLOW CONTACTS :Account settings",
            "NICKNAME alpha :Reserved nickname",
        ];
        assert_eq!(settings(&mut client)?, removed);
        assert_eq!(settings(&mut other)?, removed);
        Ok(())
    })
}
