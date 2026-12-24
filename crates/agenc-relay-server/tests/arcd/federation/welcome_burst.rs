//! The welcome burst of an edge: a client that negotiated
//! `agenc.ag/recovery` receives `NOTE * RECOVERY_EPOCH` with the epoch the
//! edge's `CAP LS` pinned, right after the MOTD group; the same registration
//! without the capability receives no NOTE. A login before registration ends
//! either burst with the authenticated account state, a `900` whose mask is
//! the session's own prefix, which the edge reads from the session
//! projection its coordinator installed; a guest's burst has none.

use crate::support::{
    ACCOUNT_LOGIN, TestResult, Welcomed, provision_account, run_network, welcomed,
};

/// The burst's commands without the account state.
fn before_state(plain: &Welcomed) -> Vec<&str> {
    plain
        .codes()
        .into_iter()
        .filter(|code| *code != "900")
        .collect()
}

fn recovery_note(welcome: &Welcomed) -> TestResult<String> {
    let epoch = welcome.advertised_epoch()?;
    assert_eq!(epoch.len(), 22);
    Ok(format!(
        "{} NOTE * RECOVERY_EPOCH {epoch} :Current server recovery identity",
        welcome.server()
    ))
}

#[test]
fn an_edge_sends_the_recovery_note_after_preregistration_sasl() -> TestResult {
    run_network(|network, _nodes| {
        let edge = &network.edge_a;
        let account = provision_account(edge, ACCOUNT_LOGIN)?;
        let recovery = welcomed(
            edge,
            "keeper",
            Some("sasl agenc.ag/recovery"),
            Some(account),
        )?;
        let quiet = welcomed(edge, "quiet", Some("sasl"), Some(account))?;
        let motd = before_state(&quiet);
        assert!(matches!(motd.last(), Some(&("376" | "422"))), "{motd:?}");
        assert!(!motd.contains(&"NOTE"), "{:?}", quiet.burst);
        // The account has no public label, so its state names `*`.
        let state = |welcome: &Welcomed, nickname: &str| {
            format!(
                "{} 900 {nickname} {} * :You are now logged in",
                welcome.server(),
                welcome.prefix
            )
        };
        assert_eq!(quiet.burst.last(), Some(&state(&quiet, "quiet")));
        assert_eq!(
            recovery.codes(),
            [motd.as_slice(), &["NOTE", "900"]].concat()
        );
        assert_eq!(
            recovery.burst.get(motd.len()..),
            Some(&[recovery_note(&recovery)?, state(&recovery, "keeper")][..])
        );
        Ok(())
    })
}

#[test]
fn an_edge_sends_the_recovery_note_to_a_guest() -> TestResult {
    run_network(|network, _nodes| {
        let edge = &network.edge_a;
        let recovery = welcomed(edge, "visitor", Some("agenc.ag/recovery"), None)?;
        let plain = welcomed(edge, "passer", Some("message-tags"), None)?;
        let motd = plain.codes();
        assert!(matches!(motd.last(), Some(&("376" | "422"))), "{motd:?}");
        assert!(!motd.contains(&"NOTE"), "{:?}", plain.burst);
        assert_eq!(recovery.codes(), [motd.as_slice(), &["NOTE"]].concat());
        assert_eq!(recovery.burst.last(), Some(&recovery_note(&recovery)?));
        Ok(())
    })
}
