//! What the welcome burst ends with: a client that negotiated
//! `agenc.ag/recovery` receives `NOTE * RECOVERY_EPOCH` with the epoch its
//! `CAP LS` pinned, right after the MOTD group; a connection that did not
//! negotiate it receives no NOTE. An authenticated registration's burst then
//! ends with `900`, whose mask is the session's own prefix; a guest's burst
//! has no `900`.

use crate::support::{
    ACCOUNT_LOGIN, DaemonProcess, NodeFixture, TestResult, command, provision_account, welcomed,
};

/// The recovery epoch every live fixture initializes its database with.
/// The `900` an authenticated registration of `nickname` ends with: the
/// session's own prefix as its mask, and `*` for an account without a public
/// label.
fn logged_in(server: &str, nickname: &str, prefix: &str) -> String {
    format!("{server} 900 {nickname} {prefix} * :You are now logged in")
}

#[test]
fn the_recovery_note_is_sent_only_to_a_recovery_client() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let epoch = fixture.recovery_epoch.to_base64url();

    let recovery = welcomed(&fixture, "keeper", Some("agenc.ag/recovery"), None)?;
    assert_eq!(recovery.advertised_epoch()?, epoch);
    let codes = recovery.codes();
    assert_eq!(
        codes,
        [
            "001", "002", "003", "004", "005", "005", "005", "251", "422", "NOTE"
        ],
        "{:?}",
        recovery.burst
    );
    let server = recovery.server();
    assert_eq!(
        recovery.burst.last().map(String::as_str),
        Some(
            format!("{server} NOTE * RECOVERY_EPOCH {epoch} :Current server recovery identity")
                .as_str()
        )
    );

    // standard-replies neither replaces nor gates the recovery capability.
    let both = welcomed(
        &fixture,
        "both",
        Some("agenc.ag/recovery standard-replies"),
        None,
    )?;
    assert_eq!(both.burst.last(), recovery.burst.last());
    for (nickname, request) in [("replies", Some("standard-replies")), ("plain", None)] {
        let quiet = welcomed(&fixture, nickname, request, None)?;
        assert!(
            quiet.burst.iter().all(|line| command(line) != "NOTE"),
            "no NOTE without agenc.ag/recovery: {:?}",
            quiet.burst
        );
        assert_eq!(
            quiet.burst.last().map(|line| command(line)),
            Some("422"),
            "{:?}",
            quiet.burst
        );
    }

    daemon.shut_down(&fixture, "welcome burst complete")?;
    Ok(())
}

#[test]
fn the_recovery_note_is_sent_after_preregistration_sasl() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let epoch = fixture.recovery_epoch.to_base64url();
    let account_id = provision_account(&fixture, ACCOUNT_LOGIN)?;

    // SASL completes (903) before CAP END. The burst is a guest's, plus the
    // authenticated account state after the NOTE.
    let recovery = welcomed(
        &fixture,
        "signed",
        Some("sasl agenc.ag/recovery"),
        Some(account_id),
    )?;
    assert_eq!(recovery.advertised_epoch()?, epoch);
    let codes = recovery.codes();
    assert_eq!(
        codes,
        [
            "001", "002", "003", "004", "005", "005", "005", "251", "422", "NOTE", "900"
        ],
        "{:?}",
        recovery.burst
    );
    let server = recovery.server();
    assert_eq!(
        recovery.burst.get(recovery.burst.len().saturating_sub(2)..),
        Some(
            &[
                format!("{server} NOTE * RECOVERY_EPOCH {epoch} :Current server recovery identity"),
                logged_in(server, "signed", &recovery.prefix),
            ][..]
        ),
        "{:?}",
        recovery.burst
    );

    // The same authenticated registration without the capability ends with
    // the MOTD group and the account state.
    let quiet = welcomed(&fixture, "unsigned", Some("sasl"), Some(account_id))?;
    let codes = quiet.codes();
    assert_eq!(
        codes,
        [
            "001", "002", "003", "004", "005", "005", "005", "251", "422", "900"
        ],
        "{:?}",
        quiet.burst
    );
    assert_eq!(
        quiet.burst.last(),
        Some(&logged_in(server, "unsigned", &quiet.prefix)),
        "{:?}",
        quiet.burst
    );

    daemon.shut_down(&fixture, "welcome burst after SASL complete")?;
    Ok(())
}
