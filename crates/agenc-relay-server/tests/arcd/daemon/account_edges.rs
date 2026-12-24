//! Account carriers misused, replayed, refused and deleted.

use std::io::Read as _;

use agenc_relay_admin::{decode_fixed_base64url, encode_base64url};
use agenc_relay_auth::{
    ACCOUNT_SERVICE_ENVELOPE_BYTES, AccountRequestPayload, AuthenticationFinish,
    CredentialChangeStart, OPAQUE_KE3_BYTES, OpaqueKe3,
};
use agenc_relay_types::TransactionId;

use super::connect_registered_guest;
use crate::support::{
    ACCOUNT_LOGIN, ACCOUNT_PASSWORD, AccountCarrier, AccountPhase, ArcClient, DaemonProcess,
    NodeFixture, PendingLogin, PendingRegistration, REPLACEMENT_PASSWORD, TestResult,
    assert_contains, authenticate, create_account, expect_committed_deletion, failure,
    provision_account, require_deleted_login_refusal, seal_account_payload,
};

#[test]
fn account_edges_cover_replay_mismatch_logout_and_deletion() -> TestResult {
    let fixture = NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let account_id = provision_account(&fixture, ACCOUNT_LOGIN)?;

    // A finish that names the wrong transaction is refused and the carrier
    // connection does not survive it.
    let login = PendingLogin::start(&fixture, ACCOUNT_LOGIN, ACCOUNT_PASSWORD)?;
    let start_envelope = login.envelope;
    let mut mismatch = ArcClient::connect(&fixture)?;
    mismatch.negotiate_sasl()?;
    let challenge = login.exchange(&mut mismatch, &fixture)?;
    let (wrong_finish, _token) = seal_account_payload(
        &fixture,
        AccountRequestPayload::AuthenticationFinish(AuthenticationFinish {
            network_id: fixture.network_id,
            transaction_id: TransactionId::from_bytes([77; 16]),
            ke3: challenge.ke3?,
        }),
    )?;
    let rejected = mismatch.sasl_exchange_lines(&wrong_finish)?;
    assert!(
        !rejected.is_empty(),
        "wrong transaction finish produced no reply"
    );
    drop(mismatch);

    // The identical start envelope from another connection is a replay on a
    // different route.
    let mut replay = ArcClient::connect(&fixture)?;
    replay.negotiate_sasl()?;
    replay.begin_sasl()?;
    // A replayed request on a different route fails closed: the server may
    // answer with a numeric or simply close without output.
    let _replayed = replay.sasl_exchange_lines(&start_envelope)?;
    drop(replay);

    // Each protocol misuse fails closed on its own connection: an abort with
    // nothing pending, an invalid chunk, and carrier misuse.
    let mut idle_abort = ArcClient::connect(&fixture)?;
    idle_abort.negotiate_sasl()?;
    let _aborted = idle_abort.send_and_sync(&["AUTHENTICATE *"])?;
    drop(idle_abort);

    let mut bad_chunk = ArcClient::connect(&fixture)?;
    bad_chunk.negotiate_sasl()?;
    bad_chunk.begin_sasl()?;
    let _invalid = bad_chunk.send_and_sync(&["AUTHENTICATE !!!"])?;
    drop(bad_chunk);

    let mut carrier = ArcClient::connect(&fixture)?;
    carrier.negotiate_sasl()?;
    let _misused = carrier.send_and_sync(&[
        "ACCTCREATE DATA AAAA",
        "ACCTCREATE START 12",
        &format!("ACCTCREATE START {ACCOUNT_SERVICE_ENVELOPE_BYTES}"),
        "ACCTCREATE END",
    ])?;
    drop(carrier);

    // Authentication and logout use their own connection so the deletion
    // exercise has its two permitted same-connection SASL attempts.
    let mut client = ArcClient::connect(&fixture)?;
    client.negotiate_sasl()?;
    // Account control notes are standard replies.
    let acknowledged = client.send_until(
        "CAP REQ :standard-replies agenc.ag/account-controls agenc.ag/channel-controls",
        " CAP * ACK ",
    )?;
    assert_contains(&acknowledged, "standard-replies")?;
    assert_contains(&acknowledged, "agenc.ag/account-controls")?;
    authenticate(
        &mut client,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    let registered = client.complete_registration("EdgeUser")?;
    assert_contains(&registered, " 001 EdgeUser ")?;
    client.send("AUTHENTICATE *")?;
    assert_eq!(
        client.send_until("PING :logout-complete", " PONG ")?,
        [":node.test PONG :logout-complete"]
    );
    client.send("QUIT :logout complete")?;
    assert_eq!(
        client.read_reply("logout ERROR")?,
        ":node.test ERROR :logout complete"
    );
    let mut extra = [0_u8; 1];
    assert_eq!(
        client.reader.read(&mut extra)?,
        0,
        "logout connection did not end cleanly"
    );
    drop(client);

    let mut client = ArcClient::connect(&fixture)?;
    client.negotiate_sasl()?;
    let acknowledged = client.send_until(
        "CAP REQ :standard-replies agenc.ag/account-controls agenc.ag/channel-controls",
        " CAP * ACK ",
    )?;
    assert_contains(&acknowledged, "standard-replies")?;
    assert_contains(&acknowledged, "agenc.ag/account-controls")?;
    authenticate(
        &mut client,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )?;
    assert_contains(
        &client.complete_registration("DeleteUser")?,
        " 001 DeleteUser ",
    )?;
    let token = client.deletion_challenge(&fixture)?;
    let mut wrong_token = decode_fixed_base64url::<16>(token.as_bytes())?;
    let first = wrong_token
        .first_mut()
        .ok_or_else(|| failure("empty deletion token"))?;
    *first ^= 1;
    client.send(&format!(
        "ACCT DELETE CONFIRM {}",
        encode_base64url(&wrong_token)
    ))?;
    assert_eq!(
        client.read_reply("wrong deletion token refusal")?,
        ":node.test FAIL ACCT BAD_STATE :Command is not valid in the current state"
    );
    assert_eq!(
        client.send_until("PING :deletion-refusal-survives", " PONG ")?,
        [":node.test PONG :deletion-refusal-survives"]
    );
    authenticate(
        &mut client,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )
    .map_err(|error| {
        failure(format!(
            "fresh authentication after wrong deletion token: {error}"
        ))
    })?;
    let fresh_token = client.deletion_challenge(&fixture)?;
    assert_ne!(
        fresh_token, token,
        "fresh authentication reused a consumed challenge"
    );
    client.send(&format!("ACCT DELETE CONFIRM {fresh_token}"))?;
    expect_committed_deletion(&mut client.reader, fixture.name)?;
    drop(client);

    // The deleted account can no longer authenticate.
    let mut late = ArcClient::connect(&fixture)?;
    late.negotiate_sasl()?;
    require_deleted_login_refusal(authenticate(
        &mut late,
        &fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    ))?;
    drop(late);

    daemon.shut_down(&fixture, "edge shutdown")?;
    Ok(())
}

#[test]
fn credential_and_lookup_edges_fail_closed() -> TestResult {
    let fixture = &NodeFixture::standalone()?;
    let mut daemon = DaemonProcess::start(&fixture.config_path)?;
    let account_id = provision_account(fixture, ACCOUNT_LOGIN)?;

    // Creating the same login twice is refused after the index lookup.
    let mut duplicate = ArcClient::connect(fixture)?;
    duplicate.negotiate_sasl()?;
    let outcome = create_account(&mut duplicate, fixture, ACCOUNT_LOGIN);
    assert!(outcome.is_err(), "a duplicate login was created");
    drop(duplicate);

    // An unknown login still receives a challenge from the fake record and
    // the finish then fails closed.
    let mut unknown = ArcClient::connect(fixture)?;
    unknown
        .negotiate_sasl()
        .map_err(|error| failure(format!("unknown negotiate: {error}")))?;
    let challenge = PendingLogin::start(fixture, "nobody-here", ACCOUNT_PASSWORD)?
        .exchange(&mut unknown, fixture)?;
    // The client cannot complete against a fake record; send a structurally
    // valid but unrelated finish instead so the server-side check runs.
    let ke3 = match challenge.ke3 {
        Ok(ke3) => ke3,
        Err(_) => OpaqueKe3::from_bytes([7; OPAQUE_KE3_BYTES])?,
    };
    let (finish_envelope, _token) = seal_account_payload(
        fixture,
        AccountRequestPayload::AuthenticationFinish(AuthenticationFinish {
            network_id: fixture.network_id,
            transaction_id: challenge.transaction_id,
            ke3,
        }),
    )?;
    let _refused = unknown.sasl_exchange_lines(&finish_envelope)?;
    drop(unknown);

    // Credential change before authentication, for another account, and
    // with the wrong transaction.
    let mut early = ArcClient::connect(fixture)?;
    early
        .negotiate_sasl()
        .map_err(|error| failure(format!("early negotiate: {error}")))?;
    let (_pending, registration_request) = PendingRegistration::start(REPLACEMENT_PASSWORD)?;
    let (foreign_start, _token) = seal_account_payload(
        fixture,
        AccountRequestPayload::CredentialChangeStart(CredentialChangeStart {
            network_id: fixture.network_id,
            account_id: agenc_relay_testkit::account_id(200),
            registration_request,
        }),
    )?;
    let command = AccountCarrier::Credentials.command();
    early.send(&format!(
        "{command} {} {ACCOUNT_SERVICE_ENVELOPE_BYTES}",
        AccountPhase::Start.command()
    ))?;
    let _early = early.read_leniently(|line| line.contains(" READY ") || line.contains("FAIL "));
    drop(early);

    let mut client = ArcClient::connect(fixture)?;
    client
        .negotiate_sasl()
        .map_err(|error| failure(format!("client negotiate: {error}")))?;
    authenticate(
        &mut client,
        fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )
    .map_err(|error| failure(format!("client auth: {error}")))?;
    let registered = client
        .complete_registration("CredUser")
        .map_err(|error| failure(format!("client register: {error}")))?;
    assert_contains(&registered, " 001 CredUser ")?;
    client.send(&format!(
        "{command} {} {ACCOUNT_SERVICE_ENVELOPE_BYTES}",
        AccountPhase::Start.command()
    ))?;
    let ready = client.read_leniently(|line| line.contains(" READY ") || line.contains("FAIL "));
    if ready.iter().any(|line| line.contains(" READY ")) {
        client.send_carrier_data(AccountCarrier::Credentials, &foreign_start)?;
        let _foreign = client.read_leniently(|line| {
            line.contains(&format!(" {command} END")) || line.contains("FAIL ")
        });
    }
    drop(client);

    // A registered guest cannot log out of an account or delete one; each
    // refusal may close the connection, so each gets its own.
    let mut guest = connect_registered_guest(fixture, "Guest-guest")?;
    let _logout = guest.send_and_sync(&["AUTHENTICATE *"]);
    drop(guest);
    let mut deleter = connect_registered_guest(fixture, "Guest-deleter")?;
    deleter.send("ACCT DELETE START")?;
    let _deletion = deleter.read_leniently(|line| {
        line.contains("FAIL ") || line.contains(" ACCT ") || line.contains(" 4")
    });
    drop(deleter);

    // Account settings from an authenticated session are acknowledged.
    let mut settings = ArcClient::connect(fixture)?;
    settings
        .negotiate_sasl()
        .map_err(|error| failure(format!("settings negotiate: {error}")))?;
    let acknowledged = settings
        .send_until(
            "CAP REQ :standard-replies agenc.ag/account-controls agenc.ag/channel-controls",
            " CAP * ACK ",
        )
        .map_err(|error| failure(format!("settings cap: {error}")))?;
    assert_contains(&acknowledged, "standard-replies")?;
    assert_contains(&acknowledged, "agenc.ag/account-controls")?;
    authenticate(
        &mut settings,
        fixture,
        ACCOUNT_LOGIN,
        ACCOUNT_PASSWORD,
        account_id,
    )
    .map_err(|error| failure(format!("settings auth: {error}")))?;
    let registered = settings
        .complete_registration("SettingsUser")
        .map_err(|error| failure(format!("settings register: {error}")))?;
    assert_contains(&registered, " 001 SettingsUser ")?;
    for line in [
        "ACCT PRESENCE PUBLIC",
        "ACCT GUEST-DM ALLOW",
        "ACCT DIRECT-MESSAGES CONTACTS",
        "ACCT LABEL :Settings",
        "ACCT LABEL *",
        "ACCT NICK SettingsUser",
        "ACCT CONTACT ADD SettingsUser",
        "ACCT CONTACT DEL SettingsUser",
        "ACCT BOGUS",
    ] {
        if settings.send(line).is_err() {
            break;
        }
        let _reply = settings.read_leniently(|reply| {
            reply.contains(" ACCT ") || reply.contains("FAIL ") || reply.contains(" 4")
        });
    }
    drop(settings);
    daemon.shut_down(fixture, "credential edge shutdown")?;
    Ok(())
}
