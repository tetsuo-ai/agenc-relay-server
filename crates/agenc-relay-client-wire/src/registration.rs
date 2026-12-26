//! The state machine of a client connection: the registration, and then the `PING`s.
//!
//! It has no socket and no clock. Its owner tells it what the client sends, what became of its
//! [actions](RegistrationAction) and what time it is.

use std::error::Error;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

use crate::message::needs_colon;
use crate::registration_command::{is_302_or_later, real_name};
use crate::sasl::{LoginAnswer, SaslAction, SaslExchange, SaslNumeric};
use crate::{
    CapError, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState, FramingError,
    MAX_NICKNAME_BYTES, MessageParseError, ParsedMessage, PostRegistrationCommandKind,
    RegistrationCapCommand, RegistrationCommand, RegistrationGrammarError,
    parse_registration_command,
};

mod ending;
pub use ending::ConnectionEnd;

/// How long a client has to register after the TLS handshake. A login has three round trips and one
/// or two password hashes on the client, and it may go through Tor.
pub const REGISTRATION_TIMEOUT_MILLIS: u64 = 60_000;
/// After so long without a line of the client the relay sends a `PING`.
pub const KEEPALIVE_IDLE_MILLIS: u64 = 120_000;
/// How long a client has to answer a `PING`.
pub const KEEPALIVE_PONG_MILLIS: u64 = 30_000;

/// What `PASS` is good for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessTokenPolicy {
    /// Nothing. The relay ignores it.
    IgnoreCompatibilityPass,
    /// It has the access token of the relay. Nobody comes in without that.
    RequireConfiguredToken,
}

/// How far a connection is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationPhase {
    /// The client is not registered yet.
    Negotiating,
    /// The client is registered.
    Registered,
    /// The connection ends. Nothing that comes now changes that.
    Closing,
}

/// Which command a registered client has sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisteredCommandKind {
    /// `NICK`: it wants another nickname.
    Nickname,
    /// A command that only registered clients have.
    Public(PostRegistrationCommandKind),
}

/// A command of a registered client that has the right form. Whether it is allowed is for others
/// to say.
pub struct RegisteredCommandHandoff {
    kind: RegisteredCommandKind,
    message: ParsedMessage,
}

impl RegisteredCommandHandoff {
    /// Reads a command that another relay passes on for a registered client of its own.
    pub fn read(message: ParsedMessage) -> Result<Self, RegistrationGrammarError> {
        let policy = AccessTokenPolicy::IgnoreCompatibilityPass;
        let kind = match parse_registration_command(&message, policy)? {
            RegistrationCommand::Nick => RegisteredCommandKind::Nickname,
            RegistrationCommand::PostRegistration(kind) => RegisteredCommandKind::Public(kind),
            _ => return Err(RegistrationGrammarError::UnknownCommand),
        };
        Ok(Self { kind, message })
    }

    /// Which command it is.
    #[must_use]
    pub const fn kind(&self) -> RegisteredCommandKind {
        self.kind
    }

    /// The line of the client.
    #[must_use]
    pub const fn message(&self) -> &ParsedMessage {
        &self.message
    }

    /// Which command it is, and the line of the client.
    #[must_use]
    pub fn into_parts(self) -> (RegisteredCommandKind, ParsedMessage) {
        (self.kind, self.message)
    }
}

impl fmt::Debug for RegisteredCommandHandoff {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RegisteredCommandHandoff")
            .field("kind", &self.kind)
            .field("parameter_count", &self.message.parameters().len())
            .field("tag_count", &self.message.tags().len())
            .finish()
    }
}

/// What the owner of the connection does next.
pub enum RegistrationAction {
    /// Answer `CAP LS`.
    CapabilityLs {
        /// The offered names, with their values for a client that knows version 302.
        tokens: Vec<String>,
        /// Whether the client can read an answer of several lines.
        multiline: bool,
    },
    /// Answer `CAP REQ`.
    CapabilityRequest(CapRequestReply),
    /// Answer `CAP LIST`.
    CapabilityList {
        /// The names of what is enabled, in the order in which the client has enabled it.
        tokens: Vec<String>,
    },
    /// Keep this nickname for the client, in place of the one that is kept for it already.
    /// A client that cannot have it still has the other one.
    ReserveNickname(String),
    /// The nickname that is kept for the client is somebody else's by now.
    ReleaseNickname,
    /// Compare this access token with the one of the relay.
    CheckAccessToken(Zeroizing<[u8; 32]>),
    /// Register the client.
    CommitRegistration {
        /// Belongs to the answer too.
        generation: u64,
        /// The nickname that is kept for the client.
        nickname: String,
        /// The real name without control characters.
        realname: String,
    },
    /// Send the welcome.
    WelcomeBurst,
    /// The next step of a login.
    Login(SaslAction),
    /// Carry out a command of a registered client.
    ForwardRegisteredCommand(RegisteredCommandHandoff),
    /// Send `433`: the client cannot have this nickname.
    NicknameInUse(String),
    /// Send `432`: this is no nickname.
    NicknameErroneous(String),
    /// Send `451`: the client is not registered yet.
    NotRegistered,
    /// Send `462`: this line has no place here any more.
    AlreadyRegistered,
    /// Send `PONG` with this text.
    Pong(String),
    /// Send `PING` with this token.
    Ping(String),
    /// End the connection.
    Close(ConnectionEnd),
}

impl fmt::Debug for RegistrationAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::CapabilityLs { .. } => "CapabilityLs",
            Self::CapabilityRequest(_) => "CapabilityRequest",
            Self::CapabilityList { .. } => "CapabilityList",
            Self::ReserveNickname(_) => "ReserveNickname",
            Self::ReleaseNickname => "ReleaseNickname",
            Self::CheckAccessToken(_) => "CheckAccessToken",
            Self::CommitRegistration { .. } => "CommitRegistration",
            Self::WelcomeBurst => "WelcomeBurst",
            Self::Login(_) => "Login",
            Self::ForwardRegisteredCommand(_) => "ForwardRegisteredCommand",
            Self::NicknameInUse(_) => "NicknameInUse",
            Self::NicknameErroneous(_) => "NicknameErroneous",
            Self::NotRegistered => "NotRegistered",
            Self::AlreadyRegistered => "AlreadyRegistered",
            Self::Pong(_) => "Pong",
            Self::Ping(_) => "Ping",
            Self::Close(_) => "Close",
        };
        formatter
            .debug_tuple("RegistrationAction")
            .field(&name)
            .finish()
    }
}

/// What became of a [`RegistrationAction`]. The answers about a nickname and an access token come
/// before the next line of the client.
#[derive(Debug, Eq, PartialEq)]
pub enum RegistrationEvent {
    /// [`RegistrationAction::ReserveNickname`] is done.
    NicknameReserved {
        /// The nickname that the action named.
        nickname: String,
        /// Whether the client can have it.
        accepted: bool,
    },
    /// [`RegistrationAction::CheckAccessToken`] is done.
    AccessTokenChecked {
        /// Whether it is the right token.
        accepted: bool,
    },
    /// [`RegistrationAction::CommitRegistration`] is done.
    RegistrationCommitted {
        /// The one that the action named.
        generation: u64,
        /// What became of the registration.
        outcome: RegistrationOutcome,
    },
    /// The account service answered.
    LoginAnswered {
        /// The attempt that [`SaslAction::Ask`] named.
        attempt: u8,
        /// The answer.
        answer: LoginAnswer,
    },
}

/// What the owner made of [`RegistrationAction::CommitRegistration`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationOutcome {
    /// The client is registered.
    Registered,
    /// Somebody else has the nickname. The client may choose another one.
    NicknameInUse,
    /// The client is not admitted, and its connection ends.
    Refused,
}

/// Why nothing is done for a line, or at a time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationError {
    /// The line came [while the registration was decided](RegistrationState::is_committing).
    OutOfTurn,
    /// The client has ended the negotiation before.
    Capability(CapError),
    /// The line has the wrong form, or the client cannot send it.
    Grammar(RegistrationGrammarError),
    /// It is time for a `PING`, but there is no token for it.
    NoPingToken,
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::OutOfTurn => "a line came while the registration was decided",
            Self::Capability(_) => "the capabilities cannot be negotiated like that",
            Self::Grammar(_) => "the line has the wrong form",
            Self::NoPingToken => "there is no token for a PING",
        };
        formatter.write_str(message)
    }
}

impl Error for RegistrationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Capability(error) => Some(error),
            Self::Grammar(error) => Some(error),
            Self::OutOfTurn | Self::NoPingToken => None,
        }
    }
}

impl From<CapError> for RegistrationError {
    fn from(error: CapError) -> Self {
        Self::Capability(error)
    }
}

impl From<RegistrationGrammarError> for RegistrationError {
    fn from(error: RegistrationGrammarError) -> Self {
        Self::Grammar(error)
    }
}

/// A `PING` of the relay whose token the client has not sent back.
struct UnansweredPing {
    token: String,
    /// When the client counts as gone. It has no deadline once it was heard in another way.
    deadline: Option<u64>,
}

/// What the relay knows of a client connection, without its session.
pub struct RegistrationState {
    phase: RegistrationPhase,
    access_policy: AccessTokenPolicy,
    cap: CapabilityState,
    /// When the time for the registration is over.
    deadline: u64,
    last_complete_message: u64,
    login: SaslExchange,
    pass_seen: bool,
    access_token_accepted: bool,
    /// The nickname that the relay keeps for the client.
    nickname: Option<String>,
    realname: Option<String>,
    /// The number of the last [`RegistrationAction::CommitRegistration`].
    last_commit: u64,
    commit_pending: bool,
    unanswered_ping: Option<UnansweredPing>,
}

impl RegistrationState {
    /// The state of a connection whose time for the registration began at `started_at`. All times
    /// are milliseconds on the same clock.
    #[must_use]
    pub fn new(started_at: u64, access_policy: AccessTokenPolicy) -> Self {
        Self {
            phase: RegistrationPhase::Negotiating,
            access_policy,
            cap: CapabilityState::default(),
            deadline: started_at.saturating_add(REGISTRATION_TIMEOUT_MILLIS),
            last_complete_message: started_at,
            login: SaslExchange::default(),
            pass_seen: false,
            access_token_accepted: access_policy == AccessTokenPolicy::IgnoreCompatibilityPass,
            nickname: None,
            realname: None,
            last_commit: 0,
            commit_pending: false,
            unanswered_ping: None,
        }
    }

    /// How far the connection is.
    #[must_use]
    pub const fn phase(&self) -> RegistrationPhase {
        self.phase
    }

    /// Whether the owner still decides about [`RegistrationAction::CommitRegistration`]. Until then
    /// no line can be processed but the [last one](is_last_line).
    #[must_use]
    pub const fn is_committing(&self) -> bool {
        self.commit_pending
    }

    /// Whether the client has to answer a `PING` of [`Self::tick`].
    #[must_use]
    pub fn has_outstanding_ping(&self) -> bool {
        self.ping_deadline().is_some()
    }

    /// Whether a line is the `PONG` to the last `PING` of [`Self::tick`].
    #[must_use]
    pub fn answers_ping(&self, message: &ParsedMessage) -> bool {
        let ping = self.unanswered_ping.as_ref();
        message.command() == "PONG"
            && ping.is_some_and(|ping| message.parameters() == [&*ping.token])
    }

    /// What the client has enabled.
    #[must_use]
    pub const fn capability_state(&self) -> &CapabilityState {
        &self.cap
    }

    /// Takes a line of the client. After one that breaks the stream nothing else can be read, so the
    /// connection ends. Lines that come [while the registration is decided](Self::is_committing)
    /// have to be kept back.
    pub fn message(
        &mut self,
        message: ParsedMessage,
        now: u64,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Closing {
            return Ok(Vec::new());
        }
        if let Some(end) = self.expired(now) {
            return Ok(self.begin_close(end));
        }
        if self.commit_pending && !is_last_line(&message) {
            return Err(RegistrationError::OutOfTurn);
        }
        self.last_complete_message = now;
        if let Some(end) = end_of_stream(&message) {
            return Ok(self.begin_close(end));
        }
        if self.phase == RegistrationPhase::Negotiating
            && message.fault().is_none()
            && !is_negotiating_command(message.command())
        {
            return Ok(vec![RegistrationAction::NotRegistered]);
        }
        let command = match parse_registration_command(&message, self.access_policy) {
            Err(
                RegistrationGrammarError::InvalidArgument | RegistrationGrammarError::InputTooLong,
            ) if message.command() == "NICK" => return Ok(vec![erroneous_nickname(&message)]),
            command => command?,
        };
        if command == RegistrationCommand::Quit {
            return Ok(self.begin_close(ConnectionEnd::Quit(quit_reason(&message))));
        }
        if self.phase == RegistrationPhase::Registered {
            return self.registered_message(message, command, advertised);
        }
        self.negotiating_message(message, command, advertised)
    }

    /// Takes what became of an action. An answer that comes too late changes nothing.
    pub fn event(&mut self, event: RegistrationEvent, now: u64) -> Vec<RegistrationAction> {
        if self.phase == RegistrationPhase::Closing {
            return Vec::new();
        }
        if let Some(end) = self.expired(now) {
            return self.begin_close(end);
        }
        match event {
            RegistrationEvent::NicknameReserved {
                nickname,
                accepted: true,
            } => {
                self.nickname = Some(nickname);
                self.register_if_complete()
            }
            RegistrationEvent::NicknameReserved { nickname, .. } => {
                vec![RegistrationAction::NicknameInUse(nickname)]
            }
            RegistrationEvent::AccessTokenChecked { accepted: true } => {
                self.access_token_accepted = true;
                Vec::new()
            }
            RegistrationEvent::AccessTokenChecked { .. } => {
                self.begin_close(ConnectionEnd::WrongAccessToken)
            }
            RegistrationEvent::RegistrationCommitted {
                generation,
                outcome,
            } => self.registration_committed(generation, outcome),
            RegistrationEvent::LoginAnswered { attempt, answer } => {
                login_actions(self.login.answer(attempt, answer))
            }
        }
    }

    fn registration_committed(
        &mut self,
        generation: u64,
        outcome: RegistrationOutcome,
    ) -> Vec<RegistrationAction> {
        if generation != self.last_commit || !self.commit_pending {
            return Vec::new();
        }
        self.commit_pending = false;
        match outcome {
            RegistrationOutcome::Registered => {
                self.phase = RegistrationPhase::Registered;
                vec![RegistrationAction::WelcomeBurst]
            }
            RegistrationOutcome::NicknameInUse => {
                // The client goes back to choosing a nickname.
                let lost = self.nickname.take().map(RegistrationAction::NicknameInUse);
                let mut actions = vec![RegistrationAction::ReleaseNickname];
                actions.extend(lost);
                actions
            }
            RegistrationOutcome::Refused => self.begin_close(ConnectionEnd::RegistrationRefused),
        }
    }

    /// Notes that the client was heard at this time, though not with a message.
    /// So it need not answer a `PING` from before.
    pub fn heard_from(&mut self, at: u64) {
        self.last_complete_message = self.last_complete_message.max(at);
        let answered_until = at.saturating_add(KEEPALIVE_PONG_MILLIS);
        if let Some(ping) = &mut self.unanswered_ping {
            let _answered = ping.deadline.take_if(|deadline| *deadline < answered_until);
        }
    }

    /// Ends the connection if its time is over, and sends a `PING` to a client that has been silent
    /// for too long.
    pub fn tick(
        &mut self,
        now: u64,
        ping_token: Option<&str>,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if let Some(end) = self.expired(now) {
            return Ok(self.begin_close(end));
        }
        let idle_until = self
            .last_complete_message
            .saturating_add(KEEPALIVE_IDLE_MILLIS);
        if self.phase != RegistrationPhase::Registered
            || self.has_outstanding_ping()
            || now < idle_until
        {
            return Ok(Vec::new());
        }
        let token = ping_token.ok_or(RegistrationError::NoPingToken)?;
        self.unanswered_ping = Some(UnansweredPing {
            token: token.to_owned(),
            deadline: Some(now.saturating_add(KEEPALIVE_PONG_MILLIS)),
        });
        Ok(vec![RegistrationAction::Ping(token.to_owned())])
    }

    fn ping_deadline(&self) -> Option<u64> {
        self.unanswered_ping.as_ref()?.deadline
    }

    fn negotiating_message(
        &mut self,
        mut message: ParsedMessage,
        command: RegistrationCommand,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        Ok(match command {
            RegistrationCommand::Cap(command) => self.cap_message(command, &message, advertised)?,
            RegistrationCommand::Pass => self.pass_message(&mut message),
            RegistrationCommand::Nick => {
                let nickname = only_parameter(&message).to_owned();
                vec![RegistrationAction::ReserveNickname(nickname)]
            }
            RegistrationCommand::User => self.user_message(&message)?,
            RegistrationCommand::Authenticate => {
                login_actions(self.login_message(&message, advertised))
            }
            RegistrationCommand::Ping => vec![pong(&message)],
            RegistrationCommand::Pong => self.pong_message(&message),
            RegistrationCommand::PostRegistration(_) => vec![RegistrationAction::NotRegistered],
            RegistrationCommand::Quit => Vec::new(),
        })
    }

    fn registered_message(
        &mut self,
        message: ParsedMessage,
        command: RegistrationCommand,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        let kind = match command {
            RegistrationCommand::Cap(command) => {
                return self.cap_message(command, &message, advertised);
            }
            RegistrationCommand::Pass
            | RegistrationCommand::User
            | RegistrationCommand::Authenticate => {
                return Ok(vec![RegistrationAction::AlreadyRegistered]);
            }
            RegistrationCommand::Ping => return Ok(vec![pong(&message)]),
            RegistrationCommand::Pong => return Ok(self.pong_message(&message)),
            RegistrationCommand::Quit => return Ok(Vec::new()),
            RegistrationCommand::Nick => RegisteredCommandKind::Nickname,
            RegistrationCommand::PostRegistration(kind) => {
                self.require_command_capabilities(kind)?;
                RegisteredCommandKind::Public(kind)
            }
        };
        let command = RegisteredCommandHandoff { kind, message };
        Ok(vec![RegistrationAction::ForwardRegisteredCommand(command)])
    }

    fn require_command_capabilities(
        &self,
        kind: PostRegistrationCommandKind,
    ) -> Result<(), RegistrationError> {
        let required: &[&str] = match kind {
            PostRegistrationCommandKind::Account(_) => {
                &["agenc.ag/account-controls", "standard-replies"]
            }
            PostRegistrationCommandKind::ChannelControl(_) => {
                &["agenc.ag/channel-controls", "standard-replies"]
            }
            PostRegistrationCommandKind::ChatHistory(_) => &["draft/chathistory"],
            _ => &[],
        };
        if required.iter().all(|name| self.cap.enabled(name)) {
            Ok(())
        } else {
            Err(RegistrationError::Grammar(
                RegistrationGrammarError::MissingCapability,
            ))
        }
    }

    /// Why the connection ends now if the client has been given time for something and that time is
    /// over.
    fn expired(&self, now: u64) -> Option<ConnectionEnd> {
        match self.phase {
            RegistrationPhase::Negotiating if now >= self.deadline => {
                Some(ConnectionEnd::RegistrationTimeout)
            }
            RegistrationPhase::Registered
                if self.ping_deadline().is_some_and(|deadline| now >= deadline) =>
            {
                Some(ConnectionEnd::PingTimeout)
            }
            _ => None,
        }
    }

    /// A login is possible while capabilities are negotiated and `sasl` is among them.
    fn login_message(
        &mut self,
        message: &ParsedMessage,
        advertised: &CapabilityProfile,
    ) -> Vec<SaslAction> {
        let offered = advertised
            .capabilities()
            .iter()
            .find(|capability| capability.name() == "sasl")
            .and_then(CapabilitySpec::value)
            .filter(|_| self.cap.enabled("sasl") && self.cap.blocks_registration());
        match offered {
            Some(offered) => self.login.receive(only_parameter(message), offered),
            None => vec![SaslAction::Numeric(SaslNumeric::Failed)],
        }
    }

    fn cap_message(
        &mut self,
        command: RegistrationCapCommand,
        message: &ParsedMessage,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        match command {
            RegistrationCapCommand::ListSupported => {
                Ok(vec![self.cap_ls_message(message, advertised)])
            }
            RegistrationCapCommand::Request => Ok(self.cap_request_message(message, advertised)),
            RegistrationCapCommand::ListEnabled => {
                let enabled = self.cap.enabled_names().iter();
                let tokens = enabled.map(ToString::to_string).collect();
                Ok(vec![RegistrationAction::CapabilityList { tokens }])
            }
            RegistrationCapCommand::End => self.cap_end_message(),
        }
    }

    fn cap_ls_message(
        &mut self,
        message: &ParsedMessage,
        advertised: &CapabilityProfile,
    ) -> RegistrationAction {
        let version = message.parameters().get(1);
        let knows_302 = version.is_some_and(|version| is_302_or_later(version));
        RegistrationAction::CapabilityLs {
            tokens: self.cap.ls(knows_302, advertised),
            multiline: knows_302,
        }
    }

    fn cap_request_message(
        &mut self,
        message: &ParsedMessage,
        advertised: &CapabilityProfile,
    ) -> Vec<RegistrationAction> {
        let request = message.parameters().get(1).map_or("", String::as_str);
        let reply = self.cap.request(request, advertised);
        let mut actions = vec![RegistrationAction::CapabilityRequest(reply)];
        if !self.cap.enabled("sasl") {
            // Whoever gives the capability back also gives up the login.
            actions.extend(login_actions(self.login.abort()));
        }
        actions
    }

    fn cap_end_message(&mut self) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Registered {
            return Ok(Vec::new());
        }
        self.cap.end()?;
        let mut actions = login_actions(self.login.abort());
        actions.extend(self.register_if_complete());
        Ok(actions)
    }

    fn pass_message(&mut self, message: &mut ParsedMessage) -> Vec<RegistrationAction> {
        if self.pass_seen || self.realname.is_some() {
            return vec![RegistrationAction::AlreadyRegistered];
        }
        self.pass_seen = true;
        if self.access_policy == AccessTokenPolicy::IgnoreCompatibilityPass {
            return Vec::new();
        }
        let text = Zeroizing::new(message.take_parameter(0).unwrap_or_default());
        let mut token = Zeroizing::new([0; 32]);
        if URL_SAFE_NO_PAD.decode_slice(text.as_bytes(), token.as_mut_slice()) == Ok(token.len()) {
            vec![RegistrationAction::CheckAccessToken(token)]
        } else {
            self.begin_close(ConnectionEnd::WrongAccessToken)
        }
    }

    fn user_message(
        &mut self,
        message: &ParsedMessage,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.realname.is_some() {
            return Ok(vec![RegistrationAction::AlreadyRegistered]);
        }
        self.realname = Some(real_name(message)?);
        Ok(self.register_if_complete())
    }

    /// Asks for the registration once the client has sent everything.
    fn register_if_complete(&mut self) -> Vec<RegistrationAction> {
        let (Some(nickname), Some(realname)) = (&self.nickname, &self.realname) else {
            return Vec::new();
        };
        if !self.access_token_accepted {
            // The token has to come before `USER`, so it does not come any more.
            return self.begin_close(ConnectionEnd::WrongAccessToken);
        }
        if self.cap.blocks_registration() {
            return Vec::new();
        }
        self.commit_pending = true;
        self.last_commit = self.last_commit.saturating_add(1);
        vec![RegistrationAction::CommitRegistration {
            generation: self.last_commit,
            nickname: nickname.clone(),
            realname: realname.clone(),
        }]
    }

    fn pong_message(&mut self, message: &ParsedMessage) -> Vec<RegistrationAction> {
        if self.answers_ping(message) {
            self.unanswered_ping = None;
        }
        Vec::new()
    }

    fn begin_close(&mut self, end: ConnectionEnd) -> Vec<RegistrationAction> {
        self.phase = RegistrationPhase::Closing;
        self.commit_pending = false;
        self.unanswered_ping = None;
        vec![RegistrationAction::Close(end)]
    }
}

/// The parameter of a command that has one. Its form has been checked.
fn only_parameter(message: &ParsedMessage) -> &str {
    message.parameters().first().map_or("", String::as_str)
}

fn is_negotiating_command(command: &str) -> bool {
    matches!(
        command,
        "CAP" | "AUTHENTICATE" | "PASS" | "NICK" | "USER" | "PING" | "PONG" | "QUIT"
    )
}

/// Whether nothing of a client can follow a line: with it the client quits, or its stream ends or
/// breaks.
#[must_use]
pub fn is_last_line(message: &ParsedMessage) -> bool {
    if message.fault().is_some() {
        return end_of_stream(message).is_some();
    }
    let policy = AccessTokenPolicy::IgnoreCompatibilityPass;
    message.command() == "QUIT"
        && parse_registration_command(message, policy) == Ok(RegistrationCommand::Quit)
}

/// Why nothing can follow a line that is no message. `None` if its client goes on.
fn end_of_stream(message: &ParsedMessage) -> Option<ConnectionEnd> {
    let reason = match message.fault()? {
        MessageParseError::EndOfStream => return Some(ConnectionEnd::EndOfStream),
        MessageParseError::Framing(
            FramingError::BareLineFeed | FramingError::BareCarriageReturn,
        ) => "A line does not end with CR LF",
        MessageParseError::Framing(FramingError::EmbeddedNul) => "A line contains NUL",
        MessageParseError::Framing(FramingError::BrokenObject) => {
            "A CONV line is broken or out of turn"
        }
        _ => return None,
    };
    Some(ConnectionEnd::BrokenStream(reason))
}

/// The answer to a `PING` of the client.
fn pong(message: &ParsedMessage) -> RegistrationAction {
    RegistrationAction::Pong(only_parameter(message).to_owned())
}

fn quit_reason(message: &ParsedMessage) -> String {
    let reason = message.parameters().first();
    reason.map_or("Client Quit", String::as_str).to_owned()
}

/// Names the requested nickname, cut to the length of a nickname so that it
/// always fits the reply. One that would need a colon cannot stand there.
fn erroneous_nickname(message: &ParsedMessage) -> RegistrationAction {
    let requested = message.parameters().first();
    let requested = requested
        .filter(|name| !needs_colon(name))
        .map_or("*", String::as_str);
    let end = requested.floor_char_boundary(MAX_NICKNAME_BYTES);
    let shown = requested.get(..end).unwrap_or("*");
    RegistrationAction::NicknameErroneous(shown.to_owned())
}

fn login_actions(actions: Vec<SaslAction>) -> Vec<RegistrationAction> {
    actions.into_iter().map(RegistrationAction::Login).collect()
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;
    use crate::{FramedLine, parse_message};

    const TOKEN: Option<&str> = Some("ABCDEFGHIJKLMNOPQRSTUV");

    /// The state of a client that has registered at the time 0.
    fn registered() -> RegistrationState {
        let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass);
        state.phase = RegistrationPhase::Registered;
        state
    }

    #[test]
    fn a_line_with_a_wrong_form_shows_that_the_client_is_there() -> Result<(), Box<dyn Error>> {
        let offer = CapabilityProfile::new(Vec::new())?;
        let mut state = registered();
        let malformed = parse_message(FramedLine::new("CAP")?)?.ok_or("an empty line")?;
        assert_eq!(
            state.message(malformed, 7, &offer).err(),
            Some(RegistrationGrammarError::NeedMoreParameters.into())
        );
        let idle_until = 7 + KEEPALIVE_IDLE_MILLIS;
        assert!(state.tick(idle_until - 1, TOKEN)?.is_empty());
        assert!(matches!(
            state.tick(idle_until, TOKEN)?.as_slice(),
            [RegistrationAction::Ping(token)] if Some(token.as_str()) == TOKEN
        ));
        Ok(())
    }

    #[test]
    fn a_client_that_is_heard_need_not_answer_a_ping_from_before() -> Result<(), Box<dyn Error>> {
        let mut state = registered();
        state.heard_from(100);
        state.heard_from(50);
        let asked_at = 100 + KEEPALIVE_IDLE_MILLIS;
        assert!(state.tick(asked_at - 1, TOKEN)?.is_empty());
        assert_eq!(state.tick(asked_at, TOKEN)?.len(), 1);

        state.heard_from(asked_at);
        assert!(state.has_outstanding_ping());
        state.heard_from(asked_at + 1);
        assert!(!state.has_outstanding_ping());
        let next = asked_at + 1 + KEEPALIVE_IDLE_MILLIS;
        assert!(state.tick(next - 1, TOKEN)?.is_empty());
        assert_eq!(state.tick(next, TOKEN)?.len(), 1);
        assert!(state.has_outstanding_ping());
        Ok(())
    }

    #[test]
    fn a_ping_needs_a_token() {
        let missing = registered().tick(KEEPALIVE_IDLE_MILLIS, None);
        assert_eq!(missing.err(), Some(RegistrationError::NoPingToken));
    }
}
