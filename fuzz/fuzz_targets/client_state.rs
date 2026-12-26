#![forbid(unsafe_code)]
#![no_main]

//! A connection from its first line to its end, as a script: every line of the input is one line
//! of the client. The first character says how the relay around the state machine behaves:
//!
//! | Bit | Meaning |
//! | --- | --- |
//! | 1 | it refuses: the nickname, the access token, the login, the registration |
//! | 2 | it answers after the next line, if it may: about the login and the registration |
//! | 4 | 40 seconds pass before the line |
//! | 8 | in the first line: clients need an access token |
//!
//! `0NICK alice` is a nickname that the client can have. A line with nothing after the first
//! character lets time pass.

use std::collections::VecDeque;

use agenc_relay_client_wire::{
    AccessTokenPolicy, CapabilityProfile, CapabilitySpec, FramedLine, LOGIN_ATTEMPTS, LoginAnswer,
    MAX_LOGIN_MESSAGE_BYTES, PAYLOAD_CHUNK_CHARACTERS, ParsedMessage, RegistrationAction,
    RegistrationEvent, RegistrationOutcome, RegistrationState, SaslAction, parse_message,
    split_capability_lines,
};
use agenc_relay_types::Nickname;
use libfuzzer_sys::fuzz_target;

const CAPABILITIES: [(&str, Option<&str>); 9] = [
    ("batch", None),
    ("cap-notify", None),
    ("draft/chathistory", None),
    ("labeled-response", None),
    ("message-ids", None),
    ("message-tags", None),
    ("sasl", Some("AGENC-PASSWORD,AGENC-DEVICE,AGENC-CREATE")),
    ("server-time", None),
    ("standard-replies", None),
];
const DEPENDENCIES: [(&str, &[&str]); 2] = [
    ("labeled-response", &["batch"]),
    (
        "draft/chathistory",
        &["batch", "server-time", "message-ids"],
    ),
];
const PING_TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const PAUSE_MILLIS: u64 = 40_000;

fuzz_target!(|data: &[u8]| {
    let Ok(script) = std::str::from_utf8(data) else {
        return;
    };
    let needs_token = data.first().is_some_and(|first| first & 8 != 0);
    let Some(mut connection) = Connection::open(needs_token) else {
        return;
    };
    for line in script.split('\n') {
        let mut characters = line.chars();
        if let Some(relay) = characters.next().map(Relay::from) {
            connection.step(relay, characters.as_str());
        }
    }
});

/// How the relay around the state machine behaves.
#[derive(Clone, Copy)]
struct Relay {
    refuses: bool,
    is_late: bool,
    pauses: bool,
}

impl From<char> for Relay {
    fn from(control: char) -> Self {
        let bits = u32::from(control);
        Self {
            refuses: bits & 1 != 0,
            is_late: bits & 2 != 0,
            pauses: bits & 4 != 0,
        }
    }
}

struct Connection {
    state: RegistrationState,
    offer: CapabilityProfile,
    now: u64,
    late: Vec<RegistrationEvent>,
    /// The lines that wait while the relay registers the client.
    waiting: VecDeque<ParsedMessage>,
    /// The nickname that the relay keeps for the client.
    nickname: Option<Nickname>,
    is_registered: bool,
    is_welcome: bool,
    is_closed: bool,
}

impl Connection {
    fn open(needs_token: bool) -> Option<Self> {
        let policy = if needs_token {
            AccessTokenPolicy::RequireConfiguredToken
        } else {
            AccessTokenPolicy::IgnoreCompatibilityPass
        };
        let offer = CAPABILITIES
            .into_iter()
            .map(|(name, value)| CapabilitySpec::new(name, value))
            .collect::<Result<_, _>>()
            .and_then(CapabilityProfile::new);
        Some(Self {
            state: RegistrationState::new(0, policy),
            offer: offer.ok()?,
            now: 0,
            late: Vec::new(),
            waiting: VecDeque::new(),
            nickname: None,
            is_registered: false,
            is_welcome: false,
            is_closed: false,
        })
    }

    fn step(&mut self, relay: Relay, line: &str) {
        let late = std::mem::take(&mut self.late);
        if relay.pauses {
            self.now += PAUSE_MILLIS;
        }
        let actions = self.state.tick(self.now, Some(PING_TOKEN));
        self.apply(actions.unwrap_or_default(), relay);
        if let Ok(line) = FramedLine::new(line)
            && let Ok(Some(message)) = parse_message(line)
        {
            self.waiting.push_back(message);
        }
        self.run_lines(relay);
        for event in late {
            self.answer(event, relay);
        }
        self.run_lines(relay);
        self.check_capabilities();
    }

    /// Runs the lines that the state machine can take now.
    fn run_lines(&mut self, relay: Relay) {
        while !self.state.is_committing()
            && let Some(message) = self.waiting.pop_front()
        {
            let actions = self.state.message(message, self.now, &self.offer);
            self.apply(actions.unwrap_or_default(), relay);
        }
    }

    fn answer(&mut self, event: RegistrationEvent, relay: Relay) {
        let actions = self.state.event(event, self.now);
        self.apply(actions, relay);
    }

    fn apply(&mut self, actions: Vec<RegistrationAction>, relay: Relay) {
        for action in actions {
            assert!(!self.is_closed, "{action:?} after the end");
            match self.perform(action, relay) {
                Some(event) if relay.is_late => self.late.push(event),
                Some(event) => self.answer(event, relay),
                None => {}
            }
        }
    }

    /// Does what the state machine asks for. Returns the answer to it, if that may come late.
    fn perform(&mut self, action: RegistrationAction, relay: Relay) -> Option<RegistrationEvent> {
        let accepted = !relay.refuses;
        match action {
            RegistrationAction::ReserveNickname(nickname) => {
                if accepted {
                    self.nickname = Some(nickname.clone());
                }
                let reserved = RegistrationEvent::NicknameReserved { nickname, accepted };
                self.answer(reserved, relay);
            }
            RegistrationAction::ReleaseNickname => self.nickname = None,
            RegistrationAction::CheckAccessToken(_) => {
                self.answer(RegistrationEvent::AccessTokenChecked { accepted }, relay);
            }
            RegistrationAction::CommitRegistration {
                generation,
                nickname,
                ..
            } => {
                assert!(self.nickname == Some(nickname));
                return Some(self.commit(generation, relay));
            }
            RegistrationAction::Login(action) => return login(action, relay),
            RegistrationAction::WelcomeBurst => {
                assert!(self.is_registered && !self.is_welcome);
                self.is_welcome = true;
            }
            RegistrationAction::ForwardRegisteredCommand(_) => assert!(self.is_welcome),
            RegistrationAction::CapabilityLs { tokens, multiline } => {
                assert!(multiline || tokens.iter().all(|token| !token.contains('=')));
                check_token_lines(&tokens);
            }
            RegistrationAction::CapabilityList { tokens, .. } => check_token_lines(&tokens),
            RegistrationAction::Close(_) => self.is_closed = true,
            RegistrationAction::CapabilityRequest(_)
            | RegistrationAction::NicknameInUse(_)
            | RegistrationAction::NicknameErroneous(_)
            | RegistrationAction::NotRegistered
            | RegistrationAction::AlreadyRegistered
            | RegistrationAction::Pong(_)
            | RegistrationAction::Ping(_) => {}
        }
        None
    }

    fn commit(&mut self, generation: u64, relay: Relay) -> RegistrationEvent {
        let outcome = match (relay.refuses, relay.is_late) {
            (false, _) => {
                self.is_registered = true;
                RegistrationOutcome::Registered
            }
            (true, false) => RegistrationOutcome::NicknameInUse,
            (true, true) => RegistrationOutcome::Refused,
        };
        RegistrationEvent::RegistrationCommitted {
            generation,
            outcome,
        }
    }

    fn check_capabilities(&self) {
        let capabilities = self.state.capability_state();
        let enabled = capabilities.enabled_names();
        for (index, name) in enabled.iter().enumerate() {
            assert!(self.offer.contains(name));
            assert!(!enabled[..index].contains(name));
        }
        for (name, needed) in DEPENDENCIES {
            assert!(
                !capabilities.enabled(name)
                    || needed.iter().all(|other| capabilities.enabled(other))
            );
        }
    }
}

/// Answers for the account service.
fn login(action: SaslAction, relay: Relay) -> Option<RegistrationEvent> {
    match action {
        SaslAction::Send(parameter) => {
            assert!((1..=PAYLOAD_CHUNK_CHARACTERS).contains(&parameter.len()));
            None
        }
        SaslAction::Ask {
            attempt,
            first,
            message,
            ..
        } => {
            assert!((1..=LOGIN_ATTEMPTS).contains(&attempt));
            assert!(message.len() <= MAX_LOGIN_MESSAGE_BYTES);
            let answer = match (relay.refuses, relay.is_late) {
                (false, _) if first => LoginAnswer::Continue(message.to_vec()),
                (false, _) => LoginAnswer::Accepted(message.to_vec()),
                (true, false) => LoginAnswer::Refused(message.to_vec()),
                (true, true) => LoginAnswer::Unavailable,
            };
            Some(RegistrationEvent::LoginAnswered { attempt, answer })
        }
        SaslAction::Unavailable | SaslAction::Numeric(_) => None,
    }
}

fn check_token_lines(tokens: &[String]) {
    for budget in [1, 24, 64, 400] {
        let Ok(lines) = split_capability_lines(tokens, budget) else {
            continue;
        };
        let last = lines.len() - 1;
        for (index, line) in lines.iter().enumerate() {
            assert!(line.capabilities.len() <= budget);
            assert_eq!(line.continuation, index < last);
        }
        let split = lines
            .iter()
            .flat_map(|line| line.capabilities.split_ascii_whitespace());
        assert!(split.eq(tokens));
    }
}
