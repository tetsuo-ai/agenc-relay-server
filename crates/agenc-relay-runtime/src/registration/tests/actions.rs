//! What the router does for the state machine of a connection, and the access token.
#![forbid(unsafe_code)]

use super::support::{Harness, Options, Role, TestResult, saw};
use super::*;
use crate::accounts::AcceptedLogin;
use crate::registration::session::{Newcomer, plan_session};
use crate::test_support::{StateCoreFixture, varied_entropy};
use agenc_relay_types::{DeviceId, DisplayName, Nickname, ServerId, SessionId, UserId};

fn with_token() -> TestResult<Harness> {
    Harness::with(Options {
        access_token: Some([5; 32]),
        ..Options::role(Role::Plain)
    })
}

fn pass(token: [u8; 32]) -> String {
    format!("PASS {}", encode_base64url(&token))
}

#[tokio::test]
async fn a_node_with_an_access_token_lets_in_whoever_knows_it() -> TestResult {
    let mut harness = with_token()?;
    assert_eq!(
        harness.router.access_policy(),
        AccessTokenPolicy::RequireConfiguredToken
    );
    let sink = harness.open(1, true)?;
    harness.line(1, &pass([5; 32]))?;
    harness.line(1, "NICK keyed")?;
    harness.line(1, "USER keyed 0 * :Keyed")?;
    harness.settle().await?;
    assert!(saw(&sink, " 001 keyed "), "{:?}", sink.lines());

    // The others have a wrong token, a malformed one, and none.
    let last_lines = [
        pass([6; 32]),
        "PASS sesame".to_owned(),
        "USER stranger 0 * :Stranger".to_owned(),
    ];
    for (number, line) in (2..).zip(last_lines) {
        let sink = harness.open(number, true)?;
        harness.line(number, "NICK stranger")?;
        assert_eq!(sink.lines().len(), 0);
        let outcome = harness.line(number, &line)?;
        assert_eq!(outcome, RouteOutcome::Close(CloseReason::Refused));
        let told = [
            ":server.example 464 stranger :Password incorrect",
            ":server.example ERROR :Access token rejected",
        ];
        assert_eq!(sink.lines(), told, "{line}");
        assert!(harness.router.leases.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn an_offer_without_version_302_is_one_line_without_values() -> TestResult {
    let mut harness = Harness::with(Options::role(Role::Plain))?;
    let old = harness.open(1, true)?;
    harness.line(1, "CAP LS")?;
    let new = harness.open(2, true)?;
    harness.line(2, "CAP LS 303")?;

    let lines = new.lines();
    let (last, first) = lines.split_last().ok_or("no answer")?;
    assert!(!first.is_empty(), "{lines:?}");
    let mut names = Vec::new();
    for (line, start) in first
        .iter()
        .map(|line| (line, ":server.example CAP * LS * :"))
        .chain([(last, ":server.example CAP * LS :")])
    {
        let offered = line.strip_prefix(start).ok_or("no offer")?;
        names.extend(offered.split(' ').map(|offer| match offer.split_once('=') {
            Some((name, _value)) => name,
            None => offer,
        }));
    }
    assert!(saw(&new, " agenc.ag/privacy=v1 "), "{lines:?}");
    assert_eq!(
        old.lines(),
        [format!(":server.example CAP * LS :{}", names.join(" "))]
    );
    Ok(())
}

#[tokio::test]
async fn a_node_without_guests_turns_away_a_client_that_did_not_log_in() -> TestResult {
    let mut harness = Harness::with(Options {
        allow_guests: false,
        ..Options::role(Role::Plain)
    })?;
    let sink = harness.open(1, true)?;
    harness.line(1, "NICK guest")?;
    let outcome = harness.line(1, "USER guest 0 * :Guest")?;
    assert!(matches!(outcome, RouteOutcome::Close(CloseReason::Refused)));
    assert_eq!(
        sink.lines(),
        [":server.example ERROR :Registration rejected"]
    );
    assert!(harness.router.pending_registrations.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_guest_hears_that_it_cannot_come_in_while_memory_is_short() -> TestResult {
    let reason = "Only clients with an account can connect for now";
    for (capabilities, refusal) in [
        ("batch", format!("263 guest USER :{reason}")),
        (
            "standard-replies",
            format!("FAIL * REGISTRATION_REQUIRED :{reason}"),
        ),
    ] {
        let mut harness = Harness::new(Role::Plain)?;
        let sink = harness.open(1, true)?;
        harness.line(1, &format!("CAP REQ :{capabilities}"))?;
        harness.line(1, "NICK guest")?;
        harness.line(1, "USER guest 0 * :Guest")?;
        let context = harness.fixture.context_mut()?;
        let budget = context.backing_budget_for_test();
        let taken = budget.capacity() / 100 * 85 - budget.charged();
        let _memory = context.reserve_output_backing(usize::try_from(taken)?)?;
        let before = sink.lines().len();
        let outcome = harness.line(1, "CAP END")?;
        assert_eq!(outcome, RouteOutcome::Close(CloseReason::Refused));
        let told = [refusal.as_str(), "ERROR :Registration rejected"];
        let told = told.map(|line| format!(":server.example {line}"));
        assert_eq!(sink.lines().get(before..), Some(&told[..]));
    }
    Ok(())
}

/// Nobody learns more about an account than whether it lets them in.
#[tokio::test]
async fn an_account_that_cannot_have_a_session_is_told_apart_from_a_busy_relay() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let (account_id, generation) = fixture.store_account(31).await?;
    let login = AcceptedLogin {
        account_id,
        generation,
        device: None,
    };
    let open = |context: &mut StateCoreContext, login| {
        let newcomer = Newcomer {
            server: ServerId::from_bytes([1; 16]),
            nickname: Nickname::parse("mia").unwrap(),
            realname: DisplayName::prepare("Mia").unwrap(),
            login: Some(login),
        };
        plan_session(context, newcomer).err()
    };
    let context = fixture.context_mut()?;
    assert_eq!(open(context, login), None);
    let void = [
        AcceptedLogin {
            generation: generation.checked_add(1)?,
            ..login
        },
        AcceptedLogin {
            device: Some(DeviceId::from_bytes([1; 16])),
            ..login
        },
        AcceptedLogin {
            account_id: agenc_relay_testkit::account_id(32),
            ..login
        },
    ];
    for void in void {
        assert_eq!(open(context, void), Some(DomainError::Forbidden));
    }
    context.suspend_account_for_test(account_id, 60)?;
    assert_eq!(open(context, login), Some(DomainError::Forbidden));
    context.set_untrusted_wall_for_test(None);
    assert_eq!(
        open(context, login),
        Some(DomainError::WallClockUnavailable)
    );
    Ok(())
}

/// A session needs random identifiers.
#[tokio::test]
async fn a_node_that_runs_out_of_entropy_opens_no_session() -> TestResult {
    let mut harness = Harness::with(Options {
        entropy: Vec::new(),
        ..Options::role(Role::Hosted)
    })?;
    let sink = harness.open(1, true)?;
    harness.line(1, "NICK guest")?;
    harness.line(1, "USER guest 0 * :Guest")?;
    let told = [
        ":server.example 263 guest USER :Server is busy",
        ":server.example ERROR :Registration rejected",
    ];
    assert_eq!(sink.lines(), told);
    assert!(harness.router.pending_registrations.is_empty());
    assert!(harness.router.leases.is_empty());
    Ok(())
}

#[tokio::test]
async fn a_connection_whose_session_is_unknown_to_the_state_core_ends() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _sink = harness.open(1, true)?;
    let state = harness.router.connections.values_mut().next();
    state.ok_or("no connection")?.bound = Some(BoundSession {
        session_id: SessionId::from_bytes([1; 16]),
        user_id: UserId::from_bytes([2; 16]),
    });
    let outcome = harness.drive(1, Vec::new())?;
    assert!(matches!(
        outcome,
        RouteOutcome::Close(CloseReason::Internal)
    ));
    Ok(())
}
