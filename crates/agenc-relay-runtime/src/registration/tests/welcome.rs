//! What a client reads first once it is registered.
#![forbid(unsafe_code)]

use agenc_relay_client_wire::MAX_HISTORY_LIMIT;
use agenc_relay_domain::federation::{ProjectedEvent, SessionEventView, SessionRecord};
use agenc_relay_domain::{
    AccountLabelValue, DisplayNameValue, MAX_MASK_ENTRIES_PER_LIST, MAX_MONITORED_NICKNAMES,
};
use agenc_relay_types::{Generation, Revision, SessionId, UserId};

use super::support::{Harness, Node, Options, Role, TestResult, command, commands, saw};
use super::*;
use crate::accounts::AcceptedLogin;
use crate::federation::edge::EdgeCompletion;
use crate::test_support::seed_session;

const SESSION: SessionId = SessionId::from_bytes([43; 16]);
const USER: UserId = UserId::from_bytes([44; 16]);

/// The lines from the welcome on.
fn welcome(lines: &[String]) -> TestResult<Vec<String>> {
    let first = lines.iter().position(|line| command(line) == "001");
    let first = first.ok_or_else(|| format!("no welcome: {lines:?}"))?;
    Ok(lines.iter().skip(first).cloned().collect())
}

/// Tells an edge that its coordinator has opened the session of a client.
fn session_registered(harness: &mut Harness, number: u64, nick: &str) -> TestResult {
    harness.line(number, &format!("NICK {nick}"))?;
    let event_generation = harness.commit(number, &format!("USER {nick} 0 * :Real"))?;
    let context = harness.fixture.context_mut()?;
    let completion = EdgeCompletion::SessionRegistered {
        generation: ConnectionGeneration::new(number),
        session_id: SESSION,
        user_id: USER,
        event_generation,
        nickname: nick.to_owned(),
    };
    harness.router.apply_edge_completion(context, completion);
    Ok(())
}

#[tokio::test]
async fn the_parts_of_the_welcome_come_in_a_fixed_order() -> TestResult {
    for (has_history, text, expected) in [
        (
            false,
            None,
            "001 002 003 004 005 005 005 251 254 255 266 422",
        ),
        (
            true,
            Some("first line\nsecond line"),
            "001 002 003 004 005 005 005 005 251 254 255 266 375 372 372 376",
        ),
    ] {
        let mut harness = Harness::with(Options {
            has_history,
            ..Options::role(Role::Plain)
        })?;
        harness.fixture.context_mut()?.set_motd_for_test(text);
        let sink = harness.register(1, "reader").await?;
        let lines = sink.lines();
        assert_eq!(commands(&lines).join(" "), expected, "{lines:?}");
        let expected = if has_history {
            vec!["first line", "second line"]
        } else {
            Vec::new()
        };
        assert_eq!(motd(&lines), expected);
    }
    Ok(())
}

#[tokio::test]
async fn the_greeting_names_every_mode_that_the_limits_describe() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let lines = harness.register(1, "reader").await?.lines();
    let value = |name: &str| {
        let mut words = lines.iter().flat_map(|line| line.split(' '));
        words.find_map(|word| word.strip_prefix(name))
    };
    let modes = [value("CHANMODES="), value("PREFIX=")];
    let mut letters: Vec<char> = modes.into_iter().flatten().flat_map(str::chars).collect();
    letters.retain(char::is_ascii_alphabetic);
    letters.sort_unstable();
    let greeting = lines.iter().find(|line| command(line) == "004");
    let expected = format!(" arcd i {}", String::from_iter(letters));
    assert!(greeting.is_some_and(|line| line.ends_with(&expected)));
    Ok(())
}

#[tokio::test]
async fn the_greeting_names_the_limits_of_the_lists() -> TestResult {
    let mut harness = Harness::with(Options {
        has_history: true,
        ..Options::role(Role::Plain)
    })?;
    let sink = harness.register(1, "reader").await?;
    let masks = MAX_MASK_ENTRIES_PER_LIST;
    for limit in [
        format!(" MAXLIST=b:{masks},e:{masks},I:{masks} "),
        format!(" MONITOR={MAX_MONITORED_NICKNAMES} "),
        format!(" CHATHISTORY={MAX_HISTORY_LIMIT} "),
    ] {
        assert!(saw(&sink, &limit), "{limit}: {:?}", sink.lines());
    }
    Ok(())
}

/// The lines of the message of the day.
fn motd(lines: &[String]) -> Vec<&str> {
    let texts = lines.iter();
    texts
        .filter_map(|line| line.strip_prefix(":server.example 372 reader :"))
        .collect()
}

#[tokio::test]
async fn the_welcome_has_the_same_message_of_the_day_as_the_command() -> TestResult {
    let long = "x".repeat(10_000);
    let text = format!("one\n\n{long}\nlast");
    let mut node = Node::new()?;
    node.context()?.set_motd_for_test(Some(&text));
    let sink = node.register(1, "reader").await?;
    let welcome = sink.lines();
    let lines = motd(&welcome);
    assert_eq!(lines.len(), 5);
    assert_eq!(lines.get(..2), Some(["one", " "].as_slice()));
    assert_eq!(
        lines.iter().skip(2).copied().collect::<String>(),
        long + "last"
    );
    node.line(1, "MOTD")?;
    let all = sink.lines();
    assert_eq!(motd(all.get(welcome.len()..).ok_or("no answer")?), lines);
    Ok(())
}

/// The coordinator has sent the session, and nothing else comes from it.
#[tokio::test]
async fn an_edge_begins_a_long_welcome_as_soon_as_there_is_a_session() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    harness
        .fixture
        .context_mut()?
        .set_motd_for_test(Some(&"x\n".repeat(600)));
    let sink = harness.open(1, true)?;
    session_registered(&mut harness, 1, "reader")?;
    let lines = sink.lines();
    assert!(lines.iter().any(|line| command(line) == "001"), "{lines:?}");
    assert!(lines.iter().all(|line| command(line) != "376"), "{lines:?}");
    assert!(harness.fire_timers_at(1_000)? >= 1);
    let lines = sink.lines();
    assert_eq!(motd(&lines).len(), 600);
    assert!(lines.last().is_some_and(|line| command(line) == "376"));
    Ok(())
}

/// The answers to others can take all the room that there is for long answers.
#[tokio::test]
async fn a_client_that_the_relay_has_no_room_to_welcome_is_turned_away() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let _reader = harness.register(1, "reader").await?;
    let context = harness.fixture.context_mut()?;
    let reader = ConnectionGeneration::new(1);
    let answer = context.prepare_query_snapshot(reader, 99_500, 1)?;
    let _answer = answer.finish(99_500, 1)?;
    context.use_default_limits_for_test();
    context.set_motd_for_test(Some(&"x\n".repeat(600)));
    let sink = harness.register(2, "late").await?;
    assert_eq!(sink.closed(), Some(CloseReason::Overload));
    assert!(sink.lines().is_empty(), "{:?}", sink.lines());
    Ok(())
}

/// The others see the same address of the client that it reads here.
#[tokio::test]
async fn a_client_reads_last_as_whom_it_is_logged_in() -> TestResult {
    let mut node = Node::new()?;
    let first = node.negotiate(1, "sasl standard-replies agenc.ag/account-controls")?;
    node.create_account(1, "quinn", [5; 32]).await?;
    node.enter(1, "quinn").await?;
    let lines = first.lines();
    let state = lines.last().ok_or("no lines")?.clone();
    node.line(1, "JOIN #room")?;
    node.settle().await?;
    let lines = first.lines();
    let joined = lines.iter().find(|line| line.contains(" JOIN "));
    let mask = joined.and_then(|line| line.strip_prefix(':')?.split(' ').next());
    let mask = mask.ok_or("not in the channel")?;
    assert_eq!(
        state,
        format!(":server.example 900 quinn {mask} * :You are now logged in")
    );

    node.line(1, "ACCT LABEL Quinn")?;
    node.settle().await?;
    let second = node.negotiate(2, "sasl")?;
    let action = agenc_relay_auth::LoginAction::OpenSession;
    node.log_in(2, "quinn", action).await?;
    node.enter(2, "laptop").await?;
    let lines = second.lines();
    let state = lines.last().ok_or("no lines")?;
    assert!(state.starts_with(":server.example 900 laptop laptop!u-"));
    assert!(
        state.ends_with(".invalid Quinn :You are now logged in"),
        "{state}"
    );
    Ok(())
}

/// An edge knows the account from the session that its coordinator has sent before.
#[tokio::test]
async fn an_edge_names_the_account_of_the_session_that_it_was_sent() -> TestResult {
    for has_session in [true, false] {
        let mut harness = Harness::new(Role::Edge)?;
        let sink = harness.open(1, true)?;
        let state = harness.router.connections.values_mut().next();
        state.ok_or("no connection")?.login = Some(Login::AtCoordinator(LoginMechanism::Password));
        let cloak = agenc_relay_testkit::deterministic_cloak(12)?;
        if has_session {
            let record = SessionRecord {
                session_id: SESSION,
                user_id: USER,
                home_server_id: harness.fixture.identity.server_id,
                session_revision: Revision::new(1),
                account: Some((agenc_relay_testkit::account_id(46), Generation::new(1))),
                nickname: NicknameValue::parse("remote")?,
                display_name: DisplayNameValue::prepare("Real")?,
                public_cloak: cloak,
                account_label: Some(AccountLabelValue::parse("EdgeLabel")?),
                away: None,
            };
            let visible = ProjectedEvent::SessionVisible(SessionEventView {
                source: record.source_view(),
                home_projection: Some(record),
                channels: Vec::new(),
            });
            let edge = harness.router.edge.as_mut().ok_or("not an edge")?;
            edge.replica_mut().apply(&visible, 1)?;
        }
        session_registered(&mut harness, 1, "remote")?;
        assert_eq!(harness.sink_gone(1)?, !has_session);
        let lines = sink.lines();
        if has_session {
            let expected = "001 002 003 004 005 005 005 251 255 422 900";
            assert_eq!(commands(&lines).join(" "), expected, "{lines:?}");
            let user = std::str::from_utf8(cloak.user_component())?;
            let host = std::str::from_utf8(cloak.host_component())?;
            let state = format!(
                ":server.example 900 remote remote!u-{user}@h-{host}.invalid EdgeLabel \
                 :You are now logged in"
            );
            assert_eq!(lines.last(), Some(&state));
        } else {
            assert!(welcome(&lines).is_err(), "{lines:?}");
        }
    }
    Ok(())
}

/// The account of a login is gone. The client must not believe that it is logged in.
#[tokio::test]
async fn a_login_without_its_account_ends_the_connection() -> TestResult {
    let mut harness = Harness::new(Role::Plain)?;
    let sink = harness.register(1, "guest").await?;
    let before = sink.lines().len();
    let login = AcceptedLogin {
        account_id: agenc_relay_testkit::account_id(9),
        device: None,
        generation: Generation::new(1),
    };
    let state = harness.router.connections.values_mut().next();
    state.ok_or("no connection")?.login = Some(Login::Here(login));
    let outcome = harness.drive(1, vec![RegistrationAction::WelcomeBurst])?;
    assert!(matches!(
        outcome,
        RouteOutcome::Close(CloseReason::Internal)
    ));
    assert_eq!(sink.lines().len(), before);
    Ok(())
}

/// The lines about the number of users.
fn counters(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter(|line| matches!(command(line), "251" | "254" | "255" | "266"))
        .map(String::as_str)
        .collect()
}

#[tokio::test]
async fn a_node_on_its_own_counts_its_clients_and_channels() -> TestResult {
    let mut node = Node::new()?;
    let sink = node.register(1, "first").await?;
    let none = ":server.example 254 first 0 :channels formed";
    assert!(counters(&sink.lines()).contains(&none));
    node.line(1, "JOIN #room")?;
    node.settle().await?;
    let sink = node.register(2, "second").await?;
    assert_eq!(
        counters(&sink.lines()),
        [
            ":server.example 251 second :There are 2 users on this network",
            ":server.example 254 second 1 :channels formed",
            ":server.example 255 second :Local counts are not published by this server",
            ":server.example 266 second :Current global users: 2",
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_coordinator_counts_the_clients_of_its_edges_as_well() -> TestResult {
    let mut harness = Harness::new(Role::Coordinator)?;
    seed_session(harness.fixture.context_mut()?, 9, "remote", None)?;
    let sink = harness.register(1, "first").await?;
    assert_eq!(
        counters(&sink.lines()).first().copied(),
        Some(":server.example 251 first :There are 2 users on this network")
    );
    Ok(())
}

/// It knows only a part of the network.
#[tokio::test]
async fn an_edge_counts_nobody() -> TestResult {
    let mut harness = Harness::new(Role::Edge)?;
    let sink = harness.open(1, true)?;
    session_registered(&mut harness, 1, "first")?;
    assert_eq!(
        counters(&sink.lines()),
        [
            ":server.example 251 first :User counts are not published by this server",
            ":server.example 255 first :Local counts are not published by this server",
        ]
    );
    Ok(())
}
