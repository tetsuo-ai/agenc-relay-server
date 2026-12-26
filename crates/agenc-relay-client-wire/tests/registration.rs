//! How a client registers, what it can send before and after that, and when its connection ends.
//! The access token and the login have files of their own.

#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_wire::{
    AccessTokenPolicy, CapError, CapRequestReply, CapabilityProfile, CapabilitySpec, ConnectionEnd,
    FramedLine, FramingError, KEEPALIVE_IDLE_MILLIS, KEEPALIVE_PONG_MILLIS, ParsedMessage,
    PostRegistrationCommandKind, REGISTRATION_TIMEOUT_MILLIS, RegisteredCommandKind,
    RegistrationAction, RegistrationError, RegistrationEvent, RegistrationGrammarError,
    RegistrationOutcome, RegistrationPhase, RegistrationState, is_last_line, parse_message,
};
use agenc_relay_types::Nickname;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// When the client sends its lines, unless a test says something else.
const NOW: u64 = 5;
const USER: &str = "USER user 0 * :Real Name";
const FIRST_TOKEN: &str = "ABCDEFGHIJKLMNOPQRSTUV";
const SECOND_TOKEN: &str = "VUTSRQPONMLKJIHGFEDCBA";

struct Client {
    state: RegistrationState,
    offer: CapabilityProfile,
}

impl Client {
    fn new() -> TestResult<Self> {
        let offer = [
            ("cap-notify", None),
            ("batch", None),
            ("message-tags", None),
            ("server-time", None),
            ("message-ids", None),
            ("draft/chathistory", None),
            ("standard-replies", None),
            ("agenc.ag/account-controls", Some("v1")),
            ("agenc.ag/channel-controls", Some("v1")),
        ];
        let offer: Result<_, _> = offer
            .into_iter()
            .map(|(name, value)| CapabilitySpec::new(name, value))
            .collect();
        Ok(Self {
            state: RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass),
            offer: CapabilityProfile::new(offer?)?,
        })
    }

    fn registered() -> TestResult<Self> {
        let mut client = Self::new()?;
        client.send(USER)?;
        let commit = commit(&client.nick("Alice", true)?, "Alice")?;
        client.committed(commit, RegistrationOutcome::Registered);
        assert_eq!(client.state.phase(), RegistrationPhase::Registered);
        Ok(client)
    }

    fn take(
        &mut self,
        line: ParsedMessage,
        now: u64,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        self.state.message(line, now, &self.offer)
    }

    fn send(&mut self, line: &str) -> TestResult<Vec<RegistrationAction>> {
        Ok(self.take(parsed(line)?, NOW)?)
    }

    fn refusal(&mut self, line: &str) -> TestResult<Option<RegistrationError>> {
        Ok(self.take(parsed(line)?, NOW).err())
    }

    /// Asks for a nickname that the client can have, or that somebody else has.
    fn nick(&mut self, nickname: &str, accepted: bool) -> TestResult<Vec<RegistrationAction>> {
        let actions = self.send(&format!("NICK {nickname}"))?;
        assert!(
            matches!(&actions[..], [RegistrationAction::ReserveNickname(asked)] if asked.presentation() == nickname)
        );
        let nickname = Nickname::parse(nickname)?;
        let reserved = RegistrationEvent::NicknameReserved { nickname, accepted };
        Ok(self.state.event(reserved, NOW))
    }

    fn committed(
        &mut self,
        generation: u64,
        outcome: RegistrationOutcome,
    ) -> Vec<RegistrationAction> {
        let committed = RegistrationEvent::RegistrationCommitted {
            generation,
            outcome,
        };
        self.state.event(committed, NOW)
    }
}

fn parsed(line: &str) -> TestResult<ParsedMessage> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "no message".into())
}

/// The number under which the relay is asked to register the client with this nickname.
fn commit(actions: &[RegistrationAction], expected: &str) -> TestResult<u64> {
    match actions {
        [
            RegistrationAction::CommitRegistration {
                generation,
                nickname,
                realname,
            },
        ] if nickname.presentation() == expected && realname.as_str() == "Real Name" => {
            Ok(*generation)
        }
        other => Err(format!("no registration of {expected}: {other:?}").into()),
    }
}

fn is_closed_with(actions: &[RegistrationAction], expected: &ConnectionEnd) -> bool {
    matches!(actions, [RegistrationAction::Close(end)] if end == expected)
}

fn is_handed_on(actions: &[RegistrationAction]) -> bool {
    matches!(actions, [RegistrationAction::ForwardRegisteredCommand(_)])
}

#[test]
fn a_client_with_a_nickname_and_a_real_name_is_registered() -> TestResult {
    let mut nickname_first = Client::new()?;
    assert!(nickname_first.nick("Alice", true)?.is_empty());
    let first = nickname_first.send(USER)?;
    let mut user_first = Client::new()?;
    assert!(user_first.send(USER)?.is_empty());
    let second = user_first.nick("Alice", true)?;
    for (mut client, actions) in [(nickname_first, first), (user_first, second)] {
        let commit = commit(&actions, "Alice")?;
        assert_eq!(client.state.phase(), RegistrationPhase::Negotiating);
        let welcome = client.committed(commit, RegistrationOutcome::Registered);
        assert!(matches!(welcome[..], [RegistrationAction::WelcomeBurst]));
        assert_eq!(client.state.phase(), RegistrationPhase::Registered);
    }
    Ok(())
}

#[test]
fn a_client_that_asks_for_a_capability_is_registered_after_cap_end() -> TestResult {
    let mut client = Client::new()?;
    client.send("CAP REQ :message-tags batch")?;
    assert!(client.nick("Alice", true)?.is_empty());
    assert!(client.send(USER)?.is_empty());
    commit(&client.send("CAP END")?, "Alice")?;
    Ok(())
}

#[test]
fn a_client_is_registered_with_the_last_nickname_that_it_could_have() -> TestResult {
    let mut client = Client::new()?;
    assert!(client.nick("First", true)?.is_empty());
    assert!(client.nick("Second", true)?.is_empty());
    let refused = client.nick("Taken", false)?;
    assert!(
        matches!(&refused[..], [RegistrationAction::NicknameInUse(nickname)] if nickname.presentation() == "Taken")
    );
    commit(&client.send(USER)?, "Second")?;
    Ok(())
}

/// Only the owner of the sessions can tell for sure who has a nickname. A client that loses it at
/// the last moment chooses another one and does not have to connect again.
#[test]
fn a_client_whose_nickname_is_gone_chooses_another_one() -> TestResult {
    let mut client = Client::new()?;
    client.send(USER)?;
    let first = commit(&client.nick("First", true)?, "First")?;
    let lost = client.committed(first, RegistrationOutcome::NicknameInUse);
    assert!(matches!(
        &lost[..],
        [
            RegistrationAction::ReleaseNickname,
            RegistrationAction::NicknameInUse(nickname)
        ] if nickname.presentation() == "First"
    ));
    assert_eq!(client.state.phase(), RegistrationPhase::Negotiating);
    assert!(!client.state.is_committing());

    let second = commit(&client.nick("Second", true)?, "Second")?;
    // The first registration is over, whatever becomes of it.
    let late = client.committed(first, RegistrationOutcome::Registered);
    assert!(late.is_empty());
    assert!(client.state.is_committing());
    let welcome = client.committed(second, RegistrationOutcome::Registered);
    assert!(matches!(welcome[..], [RegistrationAction::WelcomeBurst]));
    Ok(())
}

#[test]
fn a_client_whose_nickname_is_gone_still_has_its_deadline() -> TestResult {
    let mut client = Client::new()?;
    client.send(USER)?;
    let first = commit(&client.nick("First", true)?, "First")?;
    client.committed(first, RegistrationOutcome::NicknameInUse);
    let deadline = REGISTRATION_TIMEOUT_MILLIS;
    assert!(client.state.tick(deadline - 1, None)?.is_empty());
    let late = client.state.tick(deadline, None)?;
    assert!(is_closed_with(&late, &ConnectionEnd::RegistrationTimeout));
    Ok(())
}

#[test]
fn a_client_that_is_not_admitted_loses_its_connection() -> TestResult {
    let mut client = Client::new()?;
    client.send(USER)?;
    let commit = commit(&client.nick("Alice", true)?, "Alice")?;
    let refused = client.committed(commit, RegistrationOutcome::Refused);
    assert!(is_closed_with(
        &refused,
        &ConnectionEnd::RegistrationRefused
    ));
    assert_eq!(client.state.phase(), RegistrationPhase::Closing);
    Ok(())
}

#[test]
fn lines_have_to_wait_while_a_registration_is_decided() -> TestResult {
    let mut client = Client::new()?;
    client.send(USER)?;
    assert!(!client.state.is_committing());
    let commit = commit(&client.nick("Alice", true)?, "Alice")?;
    assert!(client.state.is_committing());
    let early = client.refusal("CAP LS 302")?;
    assert_eq!(early, Some(RegistrationError::OutOfTurn));
    client.committed(commit, RegistrationOutcome::Registered);
    assert!(!client.state.is_committing());
    client.send("CAP LS 302")?;
    Ok(())
}

#[test]
fn a_client_has_to_register_before_it_sends_commands() -> TestResult {
    let mut client = Client::new()?;
    // Whether they are right does not matter yet.
    for line in ["NOTICE Target :hello", "JOIN", "ACCT", "BOGUS"] {
        let actions = client.send(line)?;
        assert!(matches!(actions[..], [RegistrationAction::NotRegistered]));
    }
    Ok(())
}

#[test]
fn a_command_of_a_registered_client_is_handed_on_with_its_kind() -> TestResult {
    let mut client = Client::registered()?;
    let notice = RegisteredCommandKind::Public(PostRegistrationCommandKind::Notice);
    for (line, kind, parameters) in [
        ("NOTICE Target :hello", notice, &["Target", "hello"][..]),
        ("NICK Next", RegisteredCommandKind::Nickname, &["Next"]),
    ] {
        let actions = client.send(line)?;
        let [RegistrationAction::ForwardRegisteredCommand(command)] = &actions[..] else {
            return Err(format!("{line} is not handed on: {actions:?}").into());
        };
        assert_eq!(command.kind(), kind, "{line}");
        assert_eq!(command.message().parameters(), parameters, "{line}");
    }
    Ok(())
}

#[test]
fn a_client_registers_only_once() -> TestResult {
    for (first, again) in [
        ("PASS once", "PASS again"),
        (USER, "PASS late"),
        (USER, USER),
    ] {
        let mut client = Client::new()?;
        assert!(client.send(first)?.is_empty());
        let actions = client.send(again)?;
        let is_refused = matches!(actions[..], [RegistrationAction::AlreadyRegistered]);
        assert!(is_refused, "{first}, {again}");
    }
    let mut client = Client::registered()?;
    for line in ["PASS late", USER, "AUTHENTICATE *"] {
        let actions = client.send(line)?;
        assert!(matches!(
            actions[..],
            [RegistrationAction::AlreadyRegistered]
        ));
    }
    Ok(())
}

#[test]
fn a_wrong_nickname_is_shown_in_the_answer_as_far_as_there_is_room() -> TestResult {
    for (requested, shown) in [
        ("bad,nick".to_owned(), "bad,nick".to_owned()),
        ("x".repeat(33), "x".repeat(32)),
        (format!("{}\u{e9}", "x".repeat(31)), "x".repeat(31)),
        (":two words".to_owned(), "*".to_owned()),
    ] {
        let actions = Client::new()?.send(&format!("NICK {requested}"))?;
        assert!(
            matches!(&actions[..], [RegistrationAction::NicknameErroneous(name)] if *name == shown),
            "{requested}"
        );
    }
    let two = Client::new()?.refusal("NICK good better")?;
    let expected = RegistrationGrammarError::InvalidArgument;
    assert_eq!(two, Some(expected.into()), "neither of them is wrong");
    Ok(())
}

#[test]
fn a_real_name_that_nobody_can_be_shown_is_refused() -> TestResult {
    let mut client = Client::new()?;
    let refused = client.refusal("USER user 0 * :\u{4e2d}\u{ad}")?;
    let expected = RegistrationGrammarError::ForbiddenCharacter;
    assert_eq!(refused, Some(expected.into()));
    client.nick("Alice", true)?;
    commit(&client.send("USER user 0 * :Real\u{7} Name")?, "Alice")?;
    Ok(())
}

#[test]
fn a_cap_command_with_a_wrong_form_is_refused() -> TestResult {
    let mut client = Client::new()?;
    for line in [
        "CAP",
        "CAP LS 302 extra",
        "CAP LS :bad",
        "CAP REQ",
        "CAP REQ extra :batch",
        "CAP WHAT",
    ] {
        assert!(client.refusal(line)?.is_some(), "{line}");
    }
    Ok(())
}

#[test]
fn a_client_ends_the_negotiation_once() -> TestResult {
    let mut client = Client::new()?;
    client.send("CAP LS")?;
    assert!(client.send("CAP END")?.is_empty());
    let again = client.refusal("CAP END")?;
    assert_eq!(again, Some(CapError::InvalidState.into()));
    Ok(())
}

/// Whoever knows a later version than 302 knows everything that 302 has.
#[test]
fn a_client_from_version_302_on_reads_values_and_answers_of_several_lines() -> TestResult {
    let far_later = "9".repeat(40);
    for (version, knows_302) in [
        ("", false),
        ("0", false),
        ("301", false),
        ("00301", false),
        ("302", true),
        ("0302", true),
        ("303", true),
        ("1000", true),
        (far_later.as_str(), true),
    ] {
        let mut client = Client::new()?;
        client.offer = CapabilityProfile::new(vec![
            CapabilitySpec::new("cap-notify", None)?,
            CapabilitySpec::new("agenc.ag/e2ee", Some("1"))?,
        ])?;
        let actions = client.send(&format!("CAP LS {version}"))?;
        let [RegistrationAction::CapabilityLs { tokens, multiline }] = &actions[..] else {
            return Err(format!("no offer for {version:?}: {actions:?}").into());
        };
        let value = if knows_302 { "=1" } else { "" };
        let expected = ["cap-notify", &format!("agenc.ag/e2ee{value}")];
        assert_eq!(tokens, &expected, "{version:?}");
        assert_eq!(*multiline, knows_302, "{version:?}");
        // The later versions have it on, and nobody asked for it before.
        assert!(matches!(
            &client.send("CAP LIST")?[..],
            [RegistrationAction::CapabilityList { tokens }] if tokens.is_empty() != knows_302
        ));
    }
    Ok(())
}

#[test]
fn a_registered_client_can_still_ask_for_capabilities() -> TestResult {
    let mut client = Client::registered()?;
    let offer = client.send("CAP LS 302")?;
    assert!(matches!(
        offer[..],
        [RegistrationAction::CapabilityLs { .. }]
    ));
    let answer = client.send("CAP REQ :message-tags batch")?;
    assert!(matches!(
        answer[..],
        [RegistrationAction::CapabilityRequest(CapRequestReply::Ack(
            _
        ))]
    ));
    let enabled = client.send("CAP LIST")?;
    assert!(matches!(
        &enabled[..],
        [RegistrationAction::CapabilityList { tokens }]
            if tokens == &["cap-notify", "message-tags", "batch"]
    ));
    assert!(client.send("CAP END")?.is_empty());
    assert_eq!(client.state.phase(), RegistrationPhase::Registered);
    Ok(())
}

/// Without them a client could not read the answer.
#[test]
fn some_commands_need_capabilities_for_as_long_as_they_are_used() -> TestResult {
    let account = ["standard-replies", "agenc.ag/account-controls"];
    let channel = ["standard-replies", "agenc.ag/channel-controls"];
    let history = ["batch", "server-time", "message-ids", "draft/chathistory"];
    for (command, needed) in [
        ("ACCT LABEL example", &account[..]),
        ("ACCT SETTINGS", &account),
        ("CHANCTL REGISTER #room", &channel),
        ("CHANCTL HISTORY #room OFF", &channel),
        ("CHATHISTORY LATEST #room * 1", &history),
    ] {
        let missing = Some(RegistrationGrammarError::MissingCapability.into());
        let mut client = Client::registered()?;
        let (last, others) = needed.split_last().ok_or("nothing is needed")?;
        assert_eq!(client.refusal(command)?, missing, "{command}");
        client.send(&format!("CAP REQ :{}", others.join(" ")))?;
        assert_eq!(client.refusal(command)?, missing, "{command}");
        client.send(&format!("CAP REQ :{last}"))?;
        assert!(is_handed_on(&client.send(command)?), "{command}");
        client.send(&format!("CAP REQ :-{last}"))?;
        assert_eq!(client.refusal(command)?, missing, "{command}");
        assert!(is_handed_on(&client.send("JOIN #room")?));
    }
    Ok(())
}

#[test]
fn a_client_can_test_the_connection_at_any_time() -> TestResult {
    for mut client in [Client::new()?, Client::registered()?] {
        assert!(matches!(
            &client.send("PING :value")?[..],
            [RegistrationAction::Pong(value)] if value == "value"
        ));
    }
    Ok(())
}

#[test]
fn a_silent_client_gets_a_ping_and_needs_the_right_pong() -> TestResult {
    let right = format!("PONG {FIRST_TOKEN}");
    for answer in [None, Some("PONG wrong"), Some(&right)] {
        let mut client = Client::registered()?;
        let ping_at = NOW + KEEPALIVE_IDLE_MILLIS;
        let early = client.state.tick(ping_at - 1, Some(FIRST_TOKEN))?;
        assert!(early.is_empty());
        assert!(matches!(
            &client.state.tick(ping_at, Some(FIRST_TOKEN))?[..],
            [RegistrationAction::Ping(token)] if token == FIRST_TOKEN
        ));
        if let Some(answer) = answer {
            client.take(parsed(answer)?, ping_at + 1)?;
        }
        let is_silent = answer != Some(&right);
        assert_eq!(client.state.has_outstanding_ping(), is_silent);
        let deadline = ping_at + KEEPALIVE_PONG_MILLIS;
        assert!(client.state.tick(deadline - 1, None)?.is_empty());
        let late = client.state.tick(deadline, None)?;
        let is_gone = is_closed_with(&late, &ConnectionEnd::PingTimeout);
        assert_eq!(is_gone, is_silent, "{answer:?}");
    }
    Ok(())
}

/// The `PONG` may be late because it is behind lines that the relay has not read yet.
#[test]
fn a_pong_belongs_to_the_last_ping_until_it_has_come() -> TestResult {
    let mut client = Client::registered()?;
    let first = parsed(&format!("PONG {FIRST_TOKEN}"))?;
    let second = parsed(&format!("PONG {SECOND_TOKEN}"))?;
    assert!(!client.state.answers_ping(&first));

    let ping_at = NOW + KEEPALIVE_IDLE_MILLIS;
    client.state.tick(ping_at, Some(FIRST_TOKEN))?;
    assert!(client.state.answers_ping(&first));
    assert!(!client.state.answers_ping(&second));
    for other in ["PING", "PONG x"] {
        let other = parsed(&format!("{other} {FIRST_TOKEN}"))?;
        assert!(!client.state.answers_ping(&other));
    }

    client.state.heard_from(ping_at + 1);
    assert!(!client.state.has_outstanding_ping());
    assert!(client.state.answers_ping(&first));
    let next_ping = ping_at + 1 + KEEPALIVE_IDLE_MILLIS;
    assert!(client.state.tick(next_ping - 1, None)?.is_empty());
    client.state.tick(next_ping, Some(SECOND_TOKEN))?;
    assert!(!client.state.answers_ping(&first));
    assert!(client.state.answers_ping(&second));

    client.take(second, next_ping + 1)?;
    assert!(!client.state.has_outstanding_ping());
    let again = parsed(&format!("PONG {SECOND_TOKEN}"))?;
    assert!(!client.state.answers_ping(&again));
    Ok(())
}

#[test]
fn a_line_that_comes_after_a_deadline_is_too_late() -> TestResult {
    let mut client = Client::new()?;
    let deadline = REGISTRATION_TIMEOUT_MILLIS;
    let in_time = client.take(parsed("PING token")?, deadline - 1)?;
    assert!(matches!(in_time[..], [RegistrationAction::Pong(_)]));
    let late = client.take(parsed("PING token")?, deadline)?;
    assert!(is_closed_with(&late, &ConnectionEnd::RegistrationTimeout));

    let mut client = Client::registered()?;
    let ping_at = NOW + KEEPALIVE_IDLE_MILLIS;
    client.state.tick(ping_at, Some(FIRST_TOKEN))?;
    let pong = parsed(&format!("PONG {FIRST_TOKEN}"))?;
    let late = client.take(pong, ping_at + KEEPALIVE_PONG_MILLIS)?;
    assert!(is_closed_with(&late, &ConnectionEnd::PingTimeout));
    Ok(())
}

/// Nothing follows it, so it needs no turn of its own while a registration is decided.
#[test]
fn the_last_line_of_a_client_ends_its_connection_at_any_time() -> TestResult {
    let committing = || -> TestResult<Client> {
        let mut client = Client::new()?;
        client.send(USER)?;
        client.nick("Alice", true)?;
        assert!(client.state.is_committing());
        Ok(client)
    };
    let broken = || ParsedMessage::broken_stream(FramingError::EmbeddedNul);
    for mut clients in [
        [Client::new()?, Client::new()?, Client::new()?],
        [committing()?, committing()?, committing()?],
        [
            Client::registered()?,
            Client::registered()?,
            Client::registered()?,
        ],
    ] {
        let lines = [
            (parsed("QUIT :Bye")?, ConnectionEnd::Quit("Bye".to_owned())),
            (ParsedMessage::end_of_stream(), ConnectionEnd::EndOfStream),
            (broken(), ConnectionEnd::BrokenStream("A line contains NUL")),
        ];
        for (client, (line, end)) in clients.iter_mut().zip(lines) {
            assert!(is_last_line(&line));
            let actions = client.take(line, NOW)?;
            assert!(is_closed_with(&actions, &end), "{}", end.reason());
            assert_eq!(client.state.phase(), RegistrationPhase::Closing);
            assert!(!client.state.is_committing());
        }
    }
    Ok(())
}

#[test]
fn a_quit_with_a_wrong_form_does_not_end_the_connection() -> TestResult {
    let wrong = parsed("QUIT two reasons")?;
    assert!(!is_last_line(&wrong));
    let mut client = Client::registered()?;
    let refused = client.take(wrong, NOW).err();
    let expected = RegistrationGrammarError::InvalidArgument;
    assert_eq!(refused, Some(expected.into()));
    assert!(is_handed_on(&client.send("JOIN #room")?));
    Ok(())
}

#[test]
fn nothing_happens_after_the_end_of_a_connection() -> TestResult {
    let mut client = Client::new()?;
    client.send("QUIT")?;
    let checked = RegistrationEvent::AccessTokenChecked { accepted: false };
    assert!(client.state.event(checked, NOW).is_empty());
    let deadline = REGISTRATION_TIMEOUT_MILLIS;
    assert!(client.state.tick(deadline, None)?.is_empty());
    for line in ["PING token", "QUIT :again"] {
        assert!(client.take(parsed(line)?, deadline)?.is_empty());
    }
    Ok(())
}
