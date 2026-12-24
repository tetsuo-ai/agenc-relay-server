//! Bounded replies and authorization through real TLS clients.

use std::thread;
use std::time::Duration;

use agenc_relay_config::{SecretSet, ValidationDepth, load_config};

use super::history::enable_history;
use super::{connect_registered_account, connect_registered_guest, exercise_account_client};
use crate::support::{ArcClient, DaemonProcess, NodeFixture, TestResult, assert_contains, failure};

fn assert_control_refused(lines: &[String]) -> TestResult {
    assert_contains(lines, " 481 ")
}

#[test]
fn missing_control_capabilities_refuse_before_mutation_and_survive_cap_removal() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    enable_history(&fixture)?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let (mut client, _) = exercise_account_client(&fixture)?;
    assert_contains(&client.send_until("JOIN #caps", " 366 ")?, " 366 ")?;
    for command in ["ACCT LABEL Refused", "CHANCTL REGISTER #caps"] {
        assert_control_refused(&client.send_and_sync(&[command.to_owned()])?)?;
    }
    client.send_until("CAP REQ :standard-replies", " ACK ")?;
    assert_control_refused(&client.send_and_sync(&["CHANCTL REGISTER #caps"])?)?;
    client.send_until(
        "CAP REQ :agenc.ag/account-controls agenc.ag/channel-controls",
        " ACK ",
    )?;
    // Success proves the refused REGISTER did not register the channel silently.
    assert_contains(
        &client.send_and_sync(&["CHANCTL REGISTER #caps"])?,
        "NOTE CHANCTL UPDATED",
    )?;
    assert_contains(
        &client.send_and_sync(&["ACCT LABEL Accepted"])?,
        "NOTE ACCT UPDATED",
    )?;
    check_history_capability(&mut client)?;
    client.send_until("CAP REQ :-standard-replies", " ACK ")?;
    assert_control_refused(&client.send_and_sync(&["ACCT LABEL RefusedAgain"])?)?;
    daemon.shut_down(&fixture, "capability regression complete")?;
    Ok(())
}

fn check_history_capability(client: &mut ArcClient) -> TestResult {
    assert_contains(
        &client.send_and_sync(&["CHANCTL HISTORY #caps ON"])?,
        "NOTE CHANCTL UPDATED",
    )?;
    let query = "CHATHISTORY LATEST #caps * 1".to_owned();
    assert_control_refused(&client.send_and_sync(std::slice::from_ref(&query))?)?;
    client.send_until(
        "CAP REQ :batch server-time message-tags message-ids draft/chathistory",
        " ACK ",
    )?;
    let history = client.send_and_sync(std::slice::from_ref(&query))?;
    assert_contains(&history, " BATCH +")?;
    assert_contains(&history, " BATCH -")?;
    client.send_until("CAP REQ :-draft/chathistory", " ACK ")?;
    assert_control_refused(&client.send_and_sync(&[query])?)
}

#[test]
fn secret_channel_mask_removal_and_controls_hide_channel_and_entry_existence() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    enable_history(&fixture)?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let (mut owner, account) = exercise_account_client(&fixture)?;
    owner.send_until("JOIN #secret", " 366 ")?;
    owner.send_until("MODE #secret +s", " MODE #secret ")?;
    owner.send_until("MODE #secret +b $n:blocked", " MODE #secret ")?;
    let mut guest = connect_registered_guest(&fixture, "LiveUser")?;
    guest.send_until(
        "CAP REQ :standard-replies agenc.ag/channel-controls",
        " ACK ",
    )?;
    for channel in ["#secret", "#absent"] {
        assert_contains(
            &guest.send_and_sync(&[format!("CHANCTL HISTORY {channel} ON")])?,
            " FAIL * REGISTRATION_REQUIRED :An account is required",
        )?;
    }
    let mut outsider = connect_registered_account(&fixture, "Outside", account)?;
    outsider.send_until(
        "CAP REQ :standard-replies agenc.ag/channel-controls",
        " ACK ",
    )?;
    outsider.send_until(
        "CAP REQ :batch server-time message-tags message-ids draft/chathistory",
        " ACK ",
    )?;
    let mut control_refusals = Vec::new();
    for channel in ["#secret", "#absent"] {
        for mask in ["$n:blocked", "$n:absent"] {
            let lines = outsider.send_and_sync(&[format!("MODE {channel} -b {mask}")])?;
            assert_contains(
                &lines,
                &format!(" FAIL MODE SECRET_UNAVAILABLE {channel} :Channel is unavailable"),
            )?;
        }
        let lines = outsider.send_and_sync(&[format!("CHANCTL HISTORY {channel} ON")])?;
        let refusal = lines
            .iter()
            .find(|line| line.contains(" 481 "))
            .ok_or_else(|| failure(format!("missing channel refusal: {lines:?}")))?;
        control_refusals.push(refusal.replace(channel, "#target"));
        assert_contains(
            &outsider.send_and_sync(&[format!("CHATHISTORY LATEST {channel} * 1")])?,
            " 481 Outside :Command is unavailable",
        )?;
    }
    assert_eq!(control_refusals.first(), control_refusals.last());
    assert_contains(
        &owner.send_until("MODE #secret -b $n:blocked", " MODE #secret ")?,
        " MODE #secret -b $n:blocked",
    )?;
    daemon.shut_down(&fixture, "privacy regression complete")?;
    Ok(())
}

/// A hidden channel that is full at the
/// operational member ceiling is refused with the same unavailable failure
/// as any unauthorized hidden JOIN, an absent name is created, and a full
/// listed channel reports its capacity outcome instead.
#[test]
fn full_hidden_channel_join_is_unavailable_and_absent_name_is_created() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    fixture.replace_in_config("[limits]\n", "[limits]\nmembers_per_channel = 2\n")?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let (mut owner, account) = exercise_account_client(&fixture)?;
    owner.send_until("JOIN #packed", " 366 ")?;
    owner.send_until("MODE #packed +s", " MODE #packed ")?;
    owner.send_until("JOIN #quiet", " 366 ")?;
    owner.send_until("MODE #quiet +p", " MODE #quiet ")?;
    owner.send_until("JOIN #open", " 366 ")?;
    let mut second = connect_registered_account(&fixture, "Second", account)?;
    // An invitation admits the second member to each hidden channel, which
    // fills every channel to the two-member ceiling.
    owner.send_until("INVITE Second #packed", " 341 ")?;
    owner.send_until("INVITE Second #quiet", " 341 ")?;
    for channel in ["#packed", "#quiet", "#open"] {
        second.send_until(&format!("JOIN {channel}"), " 366 ")?;
    }
    let mut outsider = connect_registered_account(&fixture, "Outside", account)?;
    outsider.send_until("CAP REQ :standard-replies", " ACK ")?;
    let mut guest = connect_registered_guest(&fixture, "LiveUser")?;
    guest.send_until("CAP REQ :standard-replies", " ACK ")?;
    for (client, creates_absent) in [(&mut outsider, false), (&mut guest, true)] {
        for channel in ["#packed", "#quiet"] {
            let lines = client.send_and_sync(&[format!("JOIN {channel}")])?;
            assert_contains(
                &lines,
                &format!(" FAIL JOIN SECRET_UNAVAILABLE {channel} :Channel is unavailable"),
            )?;
        }
        if creates_absent {
            // A guest may create an absent name: the creation path is a
            // documented, distinguishable outcome, not an existence leak.
            let lines = client.send_and_sync(&["JOIN #absent"])?;
            assert_contains(&lines, " 366 ")?;
        }
    }
    let open = outsider.send_and_sync(&["JOIN #open"])?;
    assert!(
        !open.iter().any(|line| line.contains("SECRET_UNAVAILABLE")),
        "a full listed channel must not read as hidden: {open:?}"
    );
    assert!(
        open.iter()
            .any(|line| line.contains("SERVER_BUSY") || line.contains(" 471 ")),
        "a full listed channel reports capacity: {open:?}"
    );
    outsider.send_until("JOIN #fresh", " 366 ")?;
    daemon.shut_down(&fixture, "join privacy regression complete")?;
    Ok(())
}

#[test]
fn disabled_client_listener_needs_no_tls_files_but_enablement_requires_them() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut config = load_config(&fixture.config_path, ValidationDepth::Host)?;
    let mut dormant = config
        .listeners
        .iter()
        .find(|listener| listener.purpose == agenc_relay_config::ListenerPurpose::ClientTls)
        .cloned()
        .ok_or("missing client listener")?;
    dormant.name = agenc_relay_config::ListenerName::parse("dormant")?;
    dormant.enabled = false;
    let tls = dormant.tls.as_mut().ok_or("missing TLS config")?;
    tls.certificate_file = fixture.root.path().join("etc/tls/missing.crt");
    tls.private_key_file = fixture.root.path().join("etc/tls/missing.key");
    config.listeners.push(dormant);
    let secrets = SecretSet::load(&config)?;
    agenc_relay_runtime::daemon::check_configuration(&config, &secrets)?;
    config
        .listeners
        .last_mut()
        .ok_or("missing dormant listener")?
        .enabled = true;
    assert!(SecretSet::load(&config).is_err());
    assert!(agenc_relay_runtime::daemon::check_configuration(&config, &secrets).is_err());
    Ok(())
}

/// Idle, healthy admission: every fresh TLS connection to an otherwise idle
/// daemon receives its registration burst on the first attempt. A silent
/// close after the handshake is a failure here, never a retry, and the
/// daemon's own log must not record a deadline or overload close for any
/// of these connections (the two listener paths that close a fresh
/// connection before its first reply).
#[test]
fn idle_healthy_admission_never_silently_closes_a_fresh_connection() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    for attempt in 1..=8_u32 {
        let client = connect_registered_guest(&fixture, "LiveUser").map_err(|error| {
            failure(format!(
                "fresh connection {attempt} of 8 did not register on its only attempt: {error}
{}",
                fixture.log_text()
            ))
        })?;
        client.quit("idle admission")?;
    }
    daemon.shut_down(&fixture, "idle admission complete")?;
    let log = fixture.log_text();
    let closes = log
        .lines()
        .filter(|line| line.contains("event=connection_closed"))
        .collect::<Vec<_>>();
    assert!(
        closes.iter().all(|line| {
            !line.contains("error=deadline") && !line.contains("error=memory_exhausted")
        }),
        "a fresh connection was closed by the daemon before its first reply:
{}",
        closes.join(
            "
"
        )
    );
    assert_contains(&[log], "event=connection_admitted")
}

/// LIST selection precedes the 200-row page and the scan is charged first:
/// with more than 200 listed channels an explicit
/// name still returns its row wherever it sorts, the unselected page holds
/// exactly 200 rows for ten query tokens, the next unselected LIST is
/// refused before any scan while the bucket is empty, and a named LIST is
/// admitted again once the bucket refilled one token.
#[test]
fn list_selection_precedes_the_page_and_the_scan_is_charged_first() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    // The shared fixture refills two query tokens a second, so under a loaded
    // gate the page's own scan can refill the burst it just spent. One token
    // per twenty seconds keeps the refusal independent of load.
    fixture.replace_in_config(
        "[limits.rate.expensive_query]\nrefill_tokens = 2\nrefill_seconds = 1\nburst = 10",
        "[limits.rate.expensive_query]\nrefill_tokens = 1\nrefill_seconds = 20\nburst = 10",
    )?;
    let fixture = &fixture;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let mut creators = Vec::new();
    let mut joined = Vec::new();
    for creator in 1..=4_u32 {
        let mut client = connect_registered_guest(fixture, &format!("Lister{creator}"))?;
        for index in 1..=51_u32 {
            let channel = format!("#late-{creator}-{index}");
            client.send_until(&format!("JOIN {channel}"), " 366 ")?;
            joined.push(channel);
        }
        creators.push(client);
    }
    assert_eq!(joined.len(), 204);
    let mut lister = connect_registered_guest(fixture, "Lister5")?;
    let page = lister.send_until("LIST", " 323 ")?;
    let rows = page.iter().filter(|line| line.contains(" 322 ")).count();
    assert_eq!(rows, 200, "the page holds exactly the ceiling: {rows} rows");
    let missing = joined
        .iter()
        .find(|channel| {
            !page
                .iter()
                .any(|line| line.contains(&format!(" {channel} ")))
        })
        .cloned()
        .ok_or_else(|| failure("every channel fit the page"))?;
    // The page cost the whole ten-token burst: another unselected LIST
    // is refused before scanning, with nothing listed.
    let refused = lister.send_and_sync(&["LIST"])?;
    assert!(
        refused
            .iter()
            .any(|line| line.contains(" 481 ") || line.contains("SERVER_BUSY")),
        "an empty bucket refuses the scan: {refused:?}"
    );
    assert!(!refused.iter().any(|line| line.contains(" 322 ")));
    // One token refills within the interval; a named LIST costs one and
    // returns the late channel the page could not hold.
    thread::sleep(Duration::from_millis(20_500));
    let named = lister.send_until(&format!("LIST {missing}"), " 323 ")?;
    assert_eq!(
        named.iter().filter(|line| line.contains(" 322 ")).count(),
        1,
        "{named:?}"
    );
    assert_contains(&named, &format!(" {missing} "))?;
    // Two names cost one token as well, and an absent name yields no row.
    thread::sleep(Duration::from_millis(20_500));
    let mixed = lister.send_until(&format!("LIST {missing},#late-absent"), " 323 ")?;
    assert_eq!(
        mixed.iter().filter(|line| line.contains(" 322 ")).count(),
        1
    );
    drop(creators);
    daemon.shut_down(fixture, "list selection complete")?;
    Ok(())
}

/// LIST is the only directory query that
/// resolves client-supplied channel names, so a named LIST
/// of a secret channel returns exactly the frames of a named LIST of an
/// absent name, and the unselected page omits the secret channel entirely.
#[test]
fn named_list_answers_a_secret_name_exactly_like_an_absent_name() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let (mut owner, account) = exercise_account_client(&fixture)?;
    owner.send_until("JOIN #hidden-directory", " 366 ")?;
    owner.send_until("MODE #hidden-directory +s", " MODE #hidden-directory ")?;
    owner.send_until("JOIN #public-directory", " 366 ")?;
    let mut outsider = connect_registered_account(&fixture, "Outside", account)?;
    outsider.send_until("CAP REQ :standard-replies", " ACK ")?;
    let hidden = outsider.send_until("LIST #hidden-directory", " 323 ")?;
    let absent = outsider.send_until("LIST #absent-directory", " 323 ")?;
    assert_eq!(hidden, absent, "a secret name must read as an absent one");
    assert!(
        !hidden.iter().any(|line| line.contains(" 322 ")),
        "no row may name a hidden channel: {hidden:?}"
    );
    // The same query shape returns the row of a listed channel, so the
    // identical pair above is a privacy decision and not a dead selector.
    let named = outsider.send_until("LIST #public-directory", " 323 ")?;
    assert_contains(&named, " #public-directory ")?;
    let page = outsider.send_until("LIST", " 323 ")?;
    assert_contains(&page, " #public-directory ")?;
    assert!(
        !page.iter().any(|line| line.contains("#hidden-directory")),
        "the unselected page omits the secret channel: {page:?}"
    );
    daemon.shut_down(&fixture, "named list privacy regression complete")?;
    Ok(())
}
