#![forbid(unsafe_code)]

//! Logging in during registration.

use std::error::Error;
use std::io;

use agenc_relay_client_wire::{
    AccessTokenPolicy, CapError, CapRequestReply, CapabilityProfile, CapabilitySpec,
    CapabilityState, FramedLine, LoginAnswer, REGISTRATION_TIMEOUT_MILLIS, RegistrationAction,
    RegistrationEvent, RegistrationOutcome, RegistrationState, ReplyKind, SafeReplyDescription,
    SaslAction, SaslNumeric, parse_message, standard_reply,
};
use agenc_relay_types::{LoginMechanism, PublicErrorCode};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

struct Client {
    state: RegistrationState,
    offered: CapabilityProfile,
}

impl Client {
    fn new() -> TestResult<Self> {
        let mut client = Self {
            state: RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?,
            offered: CapabilityProfile::new(vec![CapabilitySpec::new(
                "sasl",
                Some("AGENC-PASSWORD,AGENC-DEVICE"),
            )?])?,
        };
        client.send("CAP LS 302")?;
        client.send("CAP REQ :sasl")?;
        Ok(client)
    }

    fn send(&mut self, line: &str) -> TestResult<Vec<RegistrationAction>> {
        let message = parse_message(FramedLine::new(line)?)?
            .ok_or_else(|| io::Error::other("an empty line"))?;
        Ok(self.state.message(message, 1, &self.offered)?)
    }

    /// Sends a line and returns the steps of the login that follow.
    fn log_in(&mut self, line: &str) -> TestResult<Vec<SaslAction>> {
        login_steps(self.send(line)?)
    }

    fn answer(&mut self, answer: LoginAnswer) -> TestResult<Vec<SaslAction>> {
        let event = RegistrationEvent::LoginAnswered { attempt: 1, answer };
        login_steps(self.state.event(event, 2)?)
    }

    /// Everything a registration needs except the end of the negotiation.
    fn introduce(&mut self) -> TestResult {
        let actions = self.send("NICK alice")?;
        let Some(RegistrationAction::ReserveNickname { generation, .. }) = actions.first() else {
            return Err(format!("no reservation: {actions:?}").into());
        };
        let event = RegistrationEvent::NicknameReserved {
            generation: *generation,
            accepted: true,
        };
        self.state.event(event, 1)?;
        self.send("USER alice 0 * :Alice")?;
        Ok(())
    }
}

fn login_steps(actions: Vec<RegistrationAction>) -> TestResult<Vec<SaslAction>> {
    actions
        .into_iter()
        .map(|action| match action {
            RegistrationAction::Login(step) => Ok(step),
            other => Err(format!("not a login: {other:?}").into()),
        })
        .collect()
}

fn numeric(numeric: SaslNumeric) -> SaslAction {
    SaslAction::Numeric(numeric)
}

#[test]
fn a_client_logs_in_and_registers() -> TestResult {
    let mut client = Client::new()?;
    client.introduce()?;
    assert_eq!(
        client.log_in("AUTHENTICATE AGENC-PASSWORD")?,
        [SaslAction::Send("+".to_owned().into())]
    );
    for first in [true, false] {
        assert_eq!(
            client.log_in("AUTHENTICATE YXNr")?,
            [SaslAction::Ask {
                attempt: 1,
                mechanism: LoginMechanism::Password,
                first,
                message: b"ask".to_vec().into(),
            }]
        );
        let answer = SaslAction::Send("eWVz".to_owned().into());
        if first {
            assert_eq!(
                client.answer(LoginAnswer::Continue(b"yes".to_vec()))?,
                [answer]
            );
        } else {
            assert_eq!(
                client.answer(LoginAnswer::Accepted(b"yes".to_vec()))?,
                [answer, numeric(SaslNumeric::Success)]
            );
        }
    }
    assert!(matches!(
        client.send("CAP END")?.as_slice(),
        [RegistrationAction::CommitRegistration { .. }]
    ));
    Ok(())
}

#[test]
fn the_end_of_the_negotiation_ends_a_login() -> TestResult {
    let mut client = Client::new()?;
    client.introduce()?;
    client.log_in("AUTHENTICATE AGENC-DEVICE")?;
    client.log_in("AUTHENTICATE YXNr")?;
    let actions = client.send("CAP END")?;
    assert!(matches!(
        actions.as_slice(),
        [
            RegistrationAction::Login(SaslAction::Numeric(SaslNumeric::Aborted)),
            RegistrationAction::CommitRegistration { .. }
        ]
    ));
    assert_eq!(client.answer(LoginAnswer::Accepted(Vec::new()))?, []);
    Ok(())
}

#[test]
fn whoever_gives_sasl_back_gives_up_the_login() -> TestResult {
    let mut client = Client::new()?;
    client.log_in("AUTHENTICATE AGENC-DEVICE")?;
    let refused = client.send("CAP REQ :-sasl unknown")?;
    assert!(matches!(
        refused.as_slice(),
        [RegistrationAction::CapabilityRequest(CapRequestReply::Nak(
            _
        ))]
    ));
    let given_back = client.send("CAP REQ :-sasl")?;
    assert!(matches!(
        given_back.as_slice(),
        [
            RegistrationAction::CapabilityRequest(CapRequestReply::Ack(_)),
            RegistrationAction::Login(SaslAction::Numeric(SaslNumeric::Aborted))
        ]
    ));
    assert_eq!(client.answer(LoginAnswer::Continue(Vec::new()))?, []);
    Ok(())
}

#[test]
fn a_login_needs_an_open_negotiation_with_sasl() -> TestResult {
    let mut without = Client::new()?;
    without.send("CAP REQ :-sasl")?;
    let mut ended = Client::new()?;
    ended.send("CAP END")?;
    for client in [&mut without, &mut ended] {
        assert_eq!(
            client.log_in("AUTHENTICATE AGENC-DEVICE")?,
            [numeric(SaslNumeric::Failed)]
        );
    }
    let mut closed = Client::new()?;
    assert_eq!(
        closed.log_in("AUTHENTICATE AGENC-CREATE")?,
        [
            numeric(SaslNumeric::Mechanisms),
            numeric(SaslNumeric::Failed)
        ]
    );
    Ok(())
}

#[test]
fn a_registered_client_cannot_log_in() -> TestResult {
    let mut client = Client::new()?;
    client.introduce()?;
    let actions = client.send("CAP END")?;
    let [RegistrationAction::CommitRegistration { generation, .. }] = actions.as_slice() else {
        return Err(format!("no commit: {actions:?}").into());
    };
    let event = RegistrationEvent::RegistrationCommitted {
        generation: *generation,
        outcome: RegistrationOutcome::Registered,
    };
    client.state.event(event, 2)?;
    assert!(matches!(
        client.send("AUTHENTICATE AGENC-DEVICE")?.as_slice(),
        [RegistrationAction::AlreadyRegistered]
    ));
    Ok(())
}

#[test]
fn a_login_has_the_time_of_the_registration() -> TestResult {
    let mut client = Client::new()?;
    client.log_in("AUTHENTICATE AGENC-DEVICE")?;
    client.log_in("AUTHENTICATE YXNr")?;
    let event = RegistrationEvent::LoginAnswered {
        attempt: 1,
        answer: LoginAnswer::Continue(Vec::new()),
    };
    assert!(matches!(
        client
            .state
            .event(event, REGISTRATION_TIMEOUT_MILLIS)?
            .as_slice(),
        [RegistrationAction::Close(_)]
    ));
    assert_eq!(client.answer(LoginAnswer::Continue(Vec::new()))?, []);
    Ok(())
}

#[test]
fn the_capability_names_the_mechanisms() {
    for (value, valid) in [
        (Some("AGENC-PASSWORD"), true),
        (Some("AGENC-PASSWORD,AGENC-DEVICE,AGENC-CREATE"), true),
        (Some("AGENC-PASSWORD,PLAIN"), false),
        (Some("AGENC-PASSWORD,"), false),
        (None, false),
    ] {
        assert_eq!(
            CapabilitySpec::new("sasl", value).err(),
            (!valid).then_some(CapError::InvalidValue),
            "{value:?}"
        );
    }
}

#[test]
fn an_unreachable_account_service_has_its_own_line() -> TestResult {
    let offered = CapabilityProfile::new(vec![CapabilitySpec::new("standard-replies", None)?])?;
    let mut capabilities = CapabilityState::default();
    capabilities.ls(true, &offered)?;
    capabilities.request("standard-replies", &offered)?;
    let reply = |capabilities: &CapabilityState| {
        standard_reply(
            capabilities,
            "server",
            ReplyKind::Fail,
            "AUTHENTICATE",
            PublicErrorCode::UNAVAILABLE,
            &[],
            SafeReplyDescription::new("Account service unavailable")?,
        )
    };
    assert!(reply(&capabilities).is_ok());
    assert!(reply(&CapabilityState::default()).is_err());
    Ok(())
}
