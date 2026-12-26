//! Logging in over the lines of a client, and the sessions that follow from it.
#![forbid(unsafe_code)]

use agenc_relay_auth::{AccountAnswer, LoginAction};
use agenc_relay_client_wire::split_payload;
use agenc_relay_config::RateKey;
use agenc_relay_types::LoginMechanism;

use super::support::{Harness, Node, PASSWORD, Role, TestResult, saw};
use super::*;
use crate::test_support::{AccountClient, AccountOwner, FinishedWork, TestDevice, observer};

/// As long as the messages of a login with a password.
const MESSAGE: [u8; 1_648] = [1; 1_648];

#[tokio::test]
async fn a_new_account_is_used_at_once_and_from_another_connection() -> TestResult {
    let mut node = Node::new()?;
    node.negotiate(1, "sasl")?;
    let account = node.create_account(1, "quinn", [5; 32]).await?;
    node.enter(1, "quinn").await?;
    assert_eq!(node.account(1)?, Some(account));

    node.negotiate(2, "sasl")?;
    let (answer, codes) = node.log_in(2, "quinn", LoginAction::OpenSession).await?;
    let AccountAnswer::LoggedIn {
        account: known,
        root,
        roster_number,
    } = answer
    else {
        return Err("not logged in".into());
    };
    assert_eq!((known, root, roster_number), (account, [5; 32], 0));
    assert_eq!(codes, ["903"]);
    node.enter(2, "laptop").await?;
    assert_eq!(node.account(2)?, Some(account));
    assert!(node.is_open(1)?);
    Ok(())
}

#[tokio::test]
async fn a_client_that_is_refused_tries_again() -> TestResult {
    let mut node = Node::new()?;
    node.negotiate(1, "sasl")?;
    let account = node.create_account(1, "quinn", [5; 32]).await?;

    let sink = node.negotiate(2, "sasl")?;
    node.line(2, "AUTHENTICATE AGENC-PASSWORD")?;
    let reply = node.send(2, &MESSAGE).await?;
    assert!(reply.message.is_empty());
    assert_eq!(reply.codes, ["904"]);

    let service = AccountClient::new(node.network())?;
    let (asked, _) = service.start_login("quinn", PASSWORD)?;
    let password = Some(LoginMechanism::Password);
    let (challenge, _) = node.ask(2, password, asked).await?;
    let asked = service.guess(challenge, LoginAction::OpenSession)?;
    let (answer, codes) = node.ask(2, None, asked).await?;
    assert!(matches!(answer, AccountAnswer::LoginRefused));
    assert_eq!(codes, ["904"]);

    let (_, codes) = node.log_in(2, "quinn", LoginAction::OpenSession).await?;
    assert_eq!(codes, ["903"], "{:?}", sink.lines());
    node.enter(2, "quinn").await?;
    assert_eq!(node.account(2)?, Some(account));
    Ok(())
}

/// Sends the first message of a login, and does not wait for the answer.
fn begin_login(node: &mut Node, number: u64) -> TestResult {
    node.line(number, "AUTHENTICATE AGENC-PASSWORD")?;
    for chunk in split_payload(&MESSAGE) {
        node.line(number, &format!("AUTHENTICATE {}", chunk.as_str()))?;
    }
    Ok(())
}

/// Each of them takes several lines.
#[tokio::test]
async fn a_login_counts_once() -> TestResult {
    let mut node = Node::new()?;
    let observed = node.observe()?;
    let counted = || -> TestResult<_> {
        let started = observed.rate("authentication_started_60s")?;
        Ok((started, observed.rate("authentication_rejected_60s")?))
    };
    node.negotiate(1, "sasl")?;
    node.create_account(1, "quinn", [5; 32]).await?;
    assert_eq!(counted()?, (1, 0));
    node.negotiate(2, "sasl")?;
    node.log_in(2, "quinn", LoginAction::OpenSession).await?;
    assert_eq!(counted()?, (2, 0));

    node.negotiate(3, "sasl")?;
    node.line(3, "AUTHENTICATE AGENC-PASSWORD")?;
    assert_eq!(node.send(3, &MESSAGE).await?.codes, ["904"]);
    assert_eq!(counted()?, (3, 1));

    // Nobody has refused the login of a client that did not wait for the answer.
    node.negotiate(4, "sasl")?;
    begin_login(&mut node, 4)?;
    node.close(4)?;
    assert_eq!(counted()?, (4, 1));

    // Another command is no login.
    let refused = || observed.rate("client_commands_rejected_60s");
    let before = refused()?;
    node.line(3, "JOIN #room")?;
    assert_eq!(refused()?, before + 1);
    assert_eq!(counted()?, (4, 1));
    Ok(())
}

/// Whoever knows the password can take the account back from a stolen device.
#[tokio::test]
async fn a_new_root_key_ends_the_other_sessions_of_the_account() -> TestResult {
    let mut node = Node::new()?;
    let first = node.negotiate(1, "sasl")?;
    let account = node.create_account(1, "quinn", [5; 32]).await?;
    node.enter(1, "quinn").await?;
    let stranger = node.register(2, "stranger").await?;

    node.negotiate(3, "sasl")?;
    let (answer, codes) = node
        .log_in(3, "quinn", LoginAction::ReplaceRoot([6; 32]))
        .await?;
    assert!(matches!(
        answer,
        AccountAnswer::LoggedIn { root, .. } if root == [6; 32]
    ));
    assert_eq!(codes, ["903"]);
    let farewell = first.lines().last().cloned();
    assert_eq!(
        farewell.as_deref(),
        Some(":server.example ERROR :connection closed")
    );
    assert!(!node.is_open(1)?);
    assert!(node.is_open(2)?, "{:?}", stranger.lines());

    // The nickname of the ended session is free again.
    node.enter(3, "quinn").await?;
    assert_eq!(node.account(3)?, Some(account));
    Ok(())
}

#[tokio::test]
async fn a_deleted_account_takes_its_sessions_with_it() -> TestResult {
    let mut node = Node::new()?;
    node.negotiate(1, "sasl")?;
    node.create_account(1, "quinn", [5; 32]).await?;
    node.enter(1, "quinn").await?;

    node.negotiate(2, "sasl")?;
    let (answer, codes) = node.log_in(2, "quinn", LoginAction::DeleteAccount).await?;
    assert!(matches!(answer, AccountAnswer::Deleted));
    assert_eq!(codes, ["904"], "nobody is logged in to it");
    assert!(!node.is_open(1)?);
    node.enter(2, "guest").await?;
    assert_eq!(node.account(2)?, None);
    Ok(())
}

/// The lines of a client and the last one that it gets when it logs in from somewhere else.
const FAREWELLS: [(&str, &str); 2] = [
    (
        "sasl standard-replies",
        "NOTE * SESSION_REPLACED :connection replaced",
    ),
    ("sasl", "ERROR :connection replaced"),
];

#[tokio::test]
async fn a_device_has_one_session_and_keeps_its_nickname() -> TestResult {
    let mut node = Node::new()?;
    let owner = AccountOwner::new(node.network(), 5);
    let phone = TestDevice::new(1);
    node.negotiate(1, "sasl")?;
    let account = node.create_account(1, "quinn", owner.root()).await?;
    let roster = owner.roster(account, 1, &[&phone])?;

    for (number, (capabilities, farewell)) in (2_u8..).step_by(2).zip(FAREWELLS) {
        let (older, newer) = (u64::from(number), u64::from(number) + 1);
        let sink = node.negotiate(older, capabilities)?;
        let codes = node.log_in_device(older, &phone, &roster, [number; 32]);
        assert_eq!(codes.await?, ["903"]);
        node.enter(older, "quinn").await?;
        assert_eq!(node.account(older)?, Some(account));

        node.negotiate(newer, "sasl")?;
        let codes = node.log_in_device(newer, &phone, &roster, [number + 1; 32]);
        assert_eq!(codes.await?, ["903"]);
        assert!(
            node.is_open(older)?,
            "the new connection has no session yet"
        );
        node.enter(newer, "quinn").await?;
        assert!(!node.is_open(older)?);
        assert_eq!(
            sink.lines().last(),
            Some(&format!(":server.example {farewell}"))
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_device_that_a_newer_list_leaves_out_is_logged_out() -> TestResult {
    let mut node = Node::new()?;
    let owner = AccountOwner::new(node.network(), 5);
    let (phone, laptop) = (TestDevice::new(1), TestDevice::new(2));
    node.negotiate(1, "sasl")?;
    let account = node.create_account(1, "quinn", owner.root()).await?;
    let both = owner.roster(account, 1, &[&phone, &laptop])?;
    node.negotiate(2, "sasl")?;
    let codes = node.log_in_device(2, &phone, &both, [2; 32]).await?;
    assert_eq!(codes, ["903"]);
    node.enter(2, "phone").await?;

    let one = owner.roster(account, 2, &[&laptop])?;
    node.negotiate(3, "sasl")?;
    let codes = node.log_in_device(3, &laptop, &one, [3; 32]).await?;
    assert_eq!(codes, ["903"]);
    assert!(!node.is_open(2)?);
    node.enter(3, "laptop").await?;

    // The phone still has the older list, which counts no more.
    node.negotiate(4, "sasl")?;
    let codes = node.log_in_device(4, &phone, &both, [4; 32]).await?;
    assert_eq!(codes, ["904"]);
    assert!(node.is_open(3)?);
    Ok(())
}

#[tokio::test]
async fn an_answer_to_a_login_that_was_given_up_is_dropped() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.negotiate(1, "sasl")?;
    begin_login(&mut node, 1)?;
    node.line(1, "AUTHENTICATE *")?;
    assert!(saw(&sink, " 906 * :"), "{:?}", sink.lines());
    let before = sink.lines().len();
    node.finish_work().await?;
    assert_eq!(sink.lines().len(), before);
    node.enter(1, "guest").await?;
    assert_eq!(node.account(1)?, None);
    Ok(())
}

#[tokio::test]
async fn an_answer_for_a_connection_that_is_gone_is_dropped() -> TestResult {
    let mut harness = Harness::new(Role::Hosted)?;
    let sink = harness.open(1, true)?;
    harness.line(1, "CAP REQ :sasl")?;
    harness.line(1, "AUTHENTICATE AGENC-PASSWORD")?;
    for chunk in split_payload(&MESSAGE) {
        harness.line(1, &format!("AUTHENTICATE {}", chunk.as_str()))?;
    }
    assert_eq!(harness.state(1)?.unanswered_logins.len(), 1);
    harness.close(1)?;
    let before = sink.lines().len();
    let FinishedWork::Crypto(message) = harness.fixture.next_finished_work().await? else {
        return Err("nothing was read".into());
    };
    let context = harness.fixture.context_mut()?;
    harness.router.crypto_completed(context, message);
    assert_eq!(sink.lines().len(), before);
    assert!(harness.router.connections.is_empty());
    Ok(())
}

/// The clock stands still, so the rate does not come back. A test node has the highest rates.
#[tokio::test]
async fn only_so_many_accounts_come_from_one_place() -> TestResult {
    let mut node = Node::new()?;
    let observed = node.observe()?;
    let service = AccountClient::new(node.network())?;
    let mut answers = Vec::new();
    for number in 1..=4 {
        node.negotiate(number, "sasl standard-replies")?;
        for _ in 0..3 {
            let (asked, _) = service.start_creation("quinn", PASSWORD, None)?;
            let create = Some(LoginMechanism::Create);
            let (challenge, _) = node.ask(number, create, asked).await?;
            assert!(matches!(challenge, AccountAnswer::CreateChallenge { .. }));
            // The client pays before anybody looks at its second message.
            answers.push(node.send(number, &MESSAGE).await?.codes);
        }
    }
    let rates = node.context()?.buckets_mut().rates();
    let paid = usize::try_from(rates.get(RateKey::AccountCreation).burst)?;
    let (paid, refused) = answers.split_at_checked(paid).ok_or("too few attempts")?;
    assert!(paid.iter().all(|codes| *codes == ["904"]), "{paid:?}");
    assert!(!refused.is_empty());
    let busy = ["FAIL", "904"];
    assert!(refused.iter().all(|codes| *codes == busy), "{refused:?}");

    drop(node);
    let reasons = observed.logged("account_request_refused", "reason").await;
    let (first, rest) = reasons
        .split_at_checked(paid.len())
        .ok_or("too few lines")?;
    assert!(first.iter().all(|reason| reason == "request_unreadable"));
    assert!(rest.iter().all(|reason| reason == "rate_limit"));
    assert_eq!(rest.len(), refused.len());
    Ok(())
}

/// A node without the accounts, and an edge that cannot reach its coordinator.
#[tokio::test]
async fn a_client_that_nobody_can_log_in_may_stay_as_a_guest() -> TestResult {
    for role in [Role::Plain, Role::Edge] {
        let mut harness = Harness::new(role)?;
        let (observer, observed) = observer();
        harness.fixture.state_mut()?.install_observer(observer);
        let sink = harness.open(1, true)?;
        harness.line(1, "CAP REQ :sasl standard-replies")?;
        for (mechanism, has_replies) in [("AGENC-PASSWORD", true), ("AGENC-CREATE", false)] {
            if !has_replies {
                harness.line(1, "CAP REQ :-standard-replies")?;
            }
            harness.line(1, &format!("AUTHENTICATE {mechanism}"))?;
            let before = sink.lines().len();
            let outcome = harness.line(1, "AUTHENTICATE +")?;
            assert!(matches!(outcome, RouteOutcome::Continue));
            let lines = sink.lines();
            let answer = lines.get(before..).ok_or("no answer")?;
            let refusal = ":server.example 904 * :SASL authentication failed";
            let reason = ":server.example FAIL AUTHENTICATE UNAVAILABLE \
                          :The account service cannot answer now";
            if has_replies {
                assert_eq!(answer, [reason, refusal]);
            } else {
                assert_eq!(answer, [refusal]);
            }
        }
        assert!(harness.state(1)?.login.is_none());
        assert!(!harness.sink_gone(1)?);
        drop(harness);
        let reasons = observed.logged("account_request_refused", "reason").await;
        assert_eq!(reasons, ["unavailable"; 2]);
    }
    Ok(())
}

/// What an ordinary IRC client does that knows only `PLAIN`.
#[tokio::test]
async fn a_client_with_a_foreign_mechanism_hears_which_ones_there_are() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.open(1, true)?;
    harness.line(1, "CAP REQ :sasl")?;
    let before = sink.lines().len();
    let outcome = harness.line(1, "AUTHENTICATE PLAIN")?;
    assert!(matches!(outcome, RouteOutcome::Continue));
    let expected = [
        ":server.example 908 * AGENC-PASSWORD,AGENC-DEVICE,AGENC-CREATE \
         :are available SASL mechanisms",
        ":server.example 904 * :SASL authentication failed",
    ];
    assert_eq!(
        sink.lines().get(before..),
        Some(&expected.map(String::from)[..])
    );
    Ok(())
}
