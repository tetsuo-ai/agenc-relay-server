//! What becomes of a client on a relay that wants an access token.
#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_wire::{
    AccessTokenPolicy, CapabilityProfile, ConnectionEnd, FramedLine, RegistrationAction,
    RegistrationEvent, RegistrationPhase, RegistrationState, parse_message,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

/// A client whose nickname is always free.
struct Client(RegistrationState);

impl Client {
    fn new() -> Self {
        Self::on(AccessTokenPolicy::RequireConfiguredToken)
    }

    fn on(policy: AccessTokenPolicy) -> Self {
        Self(RegistrationState::new(0, policy))
    }

    /// Sends a line. The result is what the relay has to do, except for the nickname.
    fn send(&mut self, line: &str) -> TestResult<Vec<RegistrationAction>> {
        let message = parse_message(FramedLine::new(line)?)?.ok_or("an empty line")?;
        let offer = CapabilityProfile::new(Vec::new())?;
        let actions = self.0.message(message, 1, &offer)?;
        if let [RegistrationAction::ReserveNickname(nickname)] = &actions[..] {
            let reserved = RegistrationEvent::NicknameReserved {
                nickname: nickname.clone(),
                accepted: true,
            };
            return Ok(self.0.event(reserved, 1));
        }
        Ok(actions)
    }

    /// Sends a token of the right form and says whether it is the right one.
    fn pass(&mut self, accepted: bool) -> TestResult<Vec<RegistrationAction>> {
        let token = URL_SAFE_NO_PAD.encode([7; 32]);
        let actions = self.send(&format!("PASS {token}"))?;
        let [RegistrationAction::CheckAccessToken(token)] = &actions[..] else {
            return Err(format!("no question: {actions:?}").into());
        };
        assert_eq!(**token, [7; 32]);
        let checked = RegistrationEvent::AccessTokenChecked { accepted };
        Ok(self.0.event(checked, 1))
    }
}

fn is_turned_away(actions: &[RegistrationAction]) -> bool {
    let end = ConnectionEnd::WrongAccessToken;
    matches!(actions, [RegistrationAction::Close(reason)] if *reason == end)
}

fn is_registered(actions: &[RegistrationAction]) -> bool {
    matches!(actions, [RegistrationAction::CommitRegistration { .. }])
}

#[test]
fn a_client_with_the_right_token_is_registered() -> TestResult {
    let mut client = Client::new();
    assert!(client.pass(true)?.is_empty());
    assert!(client.send("NICK alice")?.is_empty());
    assert!(is_registered(&client.send("USER alice 0 * :Alice")?));
    Ok(())
}

#[test]
fn a_wrong_or_malformed_token_ends_the_connection() -> TestResult {
    assert!(is_turned_away(&Client::new().pass(false)?));
    let token = URL_SAFE_NO_PAD.encode([7; 32]);
    let malformed = [
        "x".to_owned(),
        token[..42].to_owned(),
        format!("{token}A"),
        // The last character has two bits that belong to no byte.
        format!("{}B", &token[..42]),
        "!".repeat(43),
        "x".repeat(300),
        ":".to_owned(),
        ":two words".to_owned(),
    ];
    for token in malformed {
        let mut client = Client::new();
        let actions = client.send(&format!("PASS {token}"))?;
        assert!(is_turned_away(&actions), "{token}: {actions:?}");
        assert_eq!(client.0.phase(), RegistrationPhase::Closing);
    }
    Ok(())
}

/// It has to come before `USER`, so nobody has to wait for the time to register to be over.
#[test]
fn a_missing_token_ends_the_connection_once_nick_and_user_are_there() -> TestResult {
    let scripts: [&[&str]; 4] = [
        &["NICK alice", "USER alice 0 * :Alice"],
        &["USER alice 0 * :Alice", "NICK alice"],
        &["CAP LS 302", "NICK alice", "USER alice 0 * :Alice"],
        &["PASS", "NICK alice", "USER alice 0 * :Alice"],
    ];
    for script in scripts {
        let mut client = Client::new();
        let (last, first) = script.split_last().ok_or("no lines")?;
        for line in first {
            let actions = client.send(line).unwrap_or_default();
            assert!(!is_turned_away(&actions), "{script:?}: {line}");
        }
        assert!(is_turned_away(&client.send(last)?), "{script:?}");
    }
    Ok(())
}

#[test]
fn a_relay_that_wants_no_token_ignores_one() -> TestResult {
    for token in ["", "a password", &"x".repeat(256)] {
        let mut client = Client::on(AccessTokenPolicy::IgnoreCompatibilityPass);
        assert!(client.send(&format!("PASS :{token}"))?.is_empty());
        assert!(client.send("NICK alice")?.is_empty());
        assert!(is_registered(&client.send("USER alice 0 * :Alice")?));
    }
    Ok(())
}
