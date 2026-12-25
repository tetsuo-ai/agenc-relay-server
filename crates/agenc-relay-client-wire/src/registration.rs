//! Pure, generation-bound client registration and keepalive coordination.

use std::error::Error;
use std::fmt;

use agenc_relay_types::{DisplayName, Nickname};
use zeroize::{Zeroize as _, Zeroizing};

use crate::message::needs_colon;
use crate::registration_command::is_302_or_later;
use crate::sasl::{LoginAnswer, SaslAction, SaslExchange, SaslNumeric};
use crate::{
    CanonicalBase64Url, CapError, CapRequestReply, CapabilityProfile, CapabilitySpec,
    CapabilityState, FramingError, MAX_NICKNAME_BYTES, MessageParseError, ParsedMessage,
    PostRegistrationCommandKind, RegistrationCapCommand, RegistrationCommand,
    RegistrationGrammarError, parse_registration_command,
};

mod ending;
pub use ending::ConnectionEnd;

/// Registration deadline after TLS completion, in monotonic milliseconds. A login has three round
/// trips and one or two password hashes on the client, and it may go through Tor.
pub const REGISTRATION_TIMEOUT_MILLIS: u64 = 60_000;
/// Complete-message idle interval before a server PING.
pub const KEEPALIVE_IDLE_MILLIS: u64 = 120_000;
/// Exact matching-PONG deadline after a server PING.
pub const KEEPALIVE_PONG_MILLIS: u64 = 30_000;

/// Whether the listener requires a 32-byte connection-admission token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessTokenPolicy {
    /// Accept and ignore one compatibility PASS of up to 256 bytes.
    IgnoreCompatibilityPass,
    /// Require an externally checked canonical 32-byte token.
    RequireConfiguredToken,
}

/// Secret bytes that zeroize on drop and do not implement [`fmt::Debug`].
///
/// ```compile_fail
/// use agenc_relay_client_wire::SecretBytes;
///
/// fn require_debug<T: std::fmt::Debug>() {}
/// require_debug::<SecretBytes>();
/// ```
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Copies bytes into an independently owned zeroizing buffer.
    pub fn new(bytes: &[u8]) -> Result<Self, RegistrationError> {
        let mut owned = Vec::new();
        owned
            .try_reserve_exact(bytes.len())
            .map_err(|_| RegistrationError::AllocationFailed)?;
        owned.extend_from_slice(bytes);
        Ok(Self(owned))
    }

    /// Borrows the secret only for an immediate external comparison.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Observable connection phase owned by the wire coordinator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationPhase {
    /// Registration inputs and external results are accepted.
    Negotiating,
    /// The generation-bound registration commit completed.
    Registered,
    /// A single close action has been issued.
    Closing,
    /// The transport confirmed closure.
    Closed,
}

/// The registered-session command class admitted at the wire boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegisteredCommandKind {
    /// A syntactically valid nickname change.
    Nickname,
    /// One exact public command grammar alternative.
    Public(PostRegistrationCommandKind),
}

/// Owned proof passed from the wire coordinator to the domain owner.
///
/// Private fields keep the command kind paired with the exact parsed message
/// that established it. The handoff does not perform target lookup,
/// authorization, policy, or domain mutation.
pub struct RegisteredCommandHandoff {
    kind: RegisteredCommandKind,
    message: ParsedMessage,
}

impl RegisteredCommandHandoff {
    fn new(kind: RegisteredCommandKind, message: ParsedMessage) -> Self {
        Self { kind, message }
    }

    /// Reads a command that another relay passes on for a registered client of its own.
    pub fn read(message: ParsedMessage) -> Result<Self, RegistrationGrammarError> {
        let policy = AccessTokenPolicy::IgnoreCompatibilityPass;
        let kind = match parse_registration_command(&message, policy)? {
            RegistrationCommand::Nick => RegisteredCommandKind::Nickname,
            RegistrationCommand::PostRegistration(kind) => RegisteredCommandKind::Public(kind),
            _ => return Err(RegistrationGrammarError::UnknownCommand),
        };
        Ok(Self::new(kind, message))
    }

    /// Returns the state-independent grammar alternative that was proved.
    #[must_use]
    pub const fn kind(&self) -> RegisteredCommandKind {
        self.kind
    }

    /// Borrows the exact parsed message retained for domain conversion.
    #[must_use]
    pub const fn message(&self) -> &ParsedMessage {
        &self.message
    }

    /// Consumes the proof into its kind and exact parsed message.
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

/// External effects requested by the pure registration coordinator.
pub enum RegistrationAction {
    /// Send CAP LS tokens in registry order.
    CapabilityLs {
        /// The offered names, with their values for a client that knows version 302.
        tokens: Vec<String>,
        /// Whether the client can read an answer of several lines.
        multiline: bool,
    },
    /// Send one atomic CAP ACK or NAK.
    CapabilityRequest(CapRequestReply),
    /// Send enabled bare names for CAP LIST.
    CapabilityList {
        /// Enabled bare capability names in negotiation order.
        tokens: Vec<String>,
    },
    /// Reserve a validated nickname under the supplied generation.
    ReserveNickname {
        /// Generation that must match the later result.
        generation: u64,
        /// Validated first wire spelling.
        nickname: String,
    },
    /// Cancel one in-flight reservation transaction idempotently.
    ///
    /// If acceptance won the race, an initial reservation is released and a
    /// replacement is rolled back to the prior generation recorded by its
    /// external owner.
    CancelNicknameReservation {
        /// In-flight reservation generation to cancel idempotently.
        generation: u64,
    },
    /// Atomically replace one held reservation with a newly validated nickname.
    ReplaceNickname {
        /// Generation that must match the later replacement result.
        generation: u64,
        /// Held reservation generation that must still own the nickname slot.
        previous_generation: u64,
        /// Validated replacement wire spelling.
        nickname: String,
    },
    /// Release one held reservation unless ownership was already transferred.
    ReleaseNickname {
        /// Held reservation generation to release idempotently.
        generation: u64,
    },
    /// Compare the configured access token outside this crate.
    CheckAccessToken {
        /// Generation that must match the later result.
        generation: u64,
        /// Zeroizing decoded token bytes.
        token: SecretBytes,
    },
    /// Commit the complete registration atomically outside this crate.
    CommitRegistration {
        /// Generation that must match the later result.
        generation: u64,
        /// Held nickname reservation transferred by the atomic commit.
        nickname_reservation_generation: u64,
        /// Globally reserved nickname.
        nickname: String,
        /// Control-stripped bounded realname.
        realname: String,
    },
    /// Send the welcome.
    WelcomeBurst,
    /// The next step of a login.
    Login(SaslAction),
    /// Transfer one validated registered-session command to the domain owner.
    ForwardRegisteredCommand(RegisteredCommandHandoff),
    /// Emit ERR_NICKNAMEINUSE (433) for the nickname whose reservation was refused.
    NicknameInUse(String),
    /// Emit ERR_ERRONEUSNICKNAME (432) for a name outside the nickname grammar.
    NicknameErroneous(String),
    /// Emit ERR_NOTREGISTERED (451).
    NotRegistered,
    /// Emit ERR_ALREADYREGISTRED (462).
    AlreadyRegistered,
    /// Emit a fixed PONG payload.
    Pong(String),
    /// Emit a server keepalive PING.
    Ping(String),
    /// Begin idempotent authoritative closure after nickname cleanup actions.
    Close(ConnectionEnd),
}

impl fmt::Debug for RegistrationAction {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::CapabilityLs { .. } => "CapabilityLs",
            Self::CapabilityRequest(_) => "CapabilityRequest",
            Self::CapabilityList { .. } => "CapabilityList",
            Self::ReserveNickname { .. } => "ReserveNickname",
            Self::CancelNicknameReservation { .. } => "CancelNicknameReservation",
            Self::ReplaceNickname { .. } => "ReplaceNickname",
            Self::ReleaseNickname { .. } => "ReleaseNickname",
            Self::CheckAccessToken { .. } => "CheckAccessToken",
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

/// Generation-bound outcomes returned by external owners.
#[derive(Debug, Eq, PartialEq)]
pub enum RegistrationEvent {
    /// Nickname reservation finished.
    NicknameReserved {
        /// Original reservation generation.
        generation: u64,
        /// Whether the global owner accepted it.
        accepted: bool,
    },
    /// Configured access-token comparison finished.
    AccessTokenChecked {
        /// Original token-check generation.
        generation: u64,
        /// Whether constant-time comparison succeeded.
        accepted: bool,
    },
    /// Atomic registration commit finished.
    RegistrationCommitted {
        /// Original commit generation.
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
    /// Transport destruction completed.
    TransportClosed,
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

/// Closed registration-wire failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistrationError {
    /// A command or parameter shape is invalid for the current state.
    InvalidCommand,
    /// NICK validation failed.
    InvalidNickname,
    /// USER or PASS ordering/shape was invalid.
    InvalidRegistrationField,
    /// CAP negotiation failed locally.
    Capability(CapError),
    /// State-independent registration grammar failed.
    Grammar(RegistrationGrammarError),
    /// A checked deadline calculation overflowed.
    Overflow,
    /// One bounded allocation failed.
    AllocationFailed,
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidCommand => "command is invalid during registration",
            Self::InvalidNickname => "nickname is invalid",
            Self::InvalidRegistrationField => "registration field or ordering is invalid",
            Self::Capability(_) => "capability negotiation is invalid",
            Self::Grammar(_) => "registration command grammar is invalid",
            Self::Overflow => "registration deadline calculation overflowed",
            Self::AllocationFailed => "registration allocation failed",
        };
        formatter.write_str(message)
    }
}

impl Error for RegistrationError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Capability(error) => Some(error),
            Self::Grammar(error) => Some(error),
            _ => None,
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

/// One connection-scoped nickname lease or in-flight lease request.
struct NicknameReservation {
    generation: u64,
    nickname: String,
}

impl NicknameReservation {
    fn new(generation: u64, nickname: String) -> Self {
        Self {
            generation,
            nickname,
        }
    }
}

impl Drop for NicknameReservation {
    fn drop(&mut self) {
        self.nickname.zeroize();
    }
}

/// A `PING` of the relay whose token the client has not sent back.
struct UnansweredPing {
    token: Zeroizing<String>,
    /// When the client counts as gone. It has no deadline once it was heard in another way.
    deadline: Option<u64>,
}

/// Pure connection-registration wire state with no socket or domain access.
pub struct RegistrationState {
    phase: RegistrationPhase,
    access_policy: AccessTokenPolicy,
    cap: CapabilityState,
    deadline: u64,
    last_complete_message: u64,
    next_generation: u64,
    token_generation: Option<u64>,
    commit_generation: Option<u64>,
    login: SaslExchange,
    pass_seen: bool,
    access_token_accepted: bool,
    user_seen: bool,
    realname: Option<String>,
    pending_nickname: Option<NicknameReservation>,
    reserved_nickname: Option<NicknameReservation>,
    commit_pending: bool,
    unanswered_ping: Option<UnansweredPing>,
}

impl RegistrationState {
    /// Starts NEGOTIATING at a caller-supplied monotonic millisecond tick.
    pub fn new(
        started_at: u64,
        access_policy: AccessTokenPolicy,
    ) -> Result<Self, RegistrationError> {
        let deadline = started_at
            .checked_add(REGISTRATION_TIMEOUT_MILLIS)
            .ok_or(RegistrationError::Overflow)?;
        Ok(Self {
            phase: RegistrationPhase::Negotiating,
            access_policy,
            cap: CapabilityState::default(),
            deadline,
            last_complete_message: started_at,
            next_generation: 0,
            token_generation: None,
            commit_generation: None,
            login: SaslExchange::default(),
            pass_seen: false,
            access_token_accepted: access_policy == AccessTokenPolicy::IgnoreCompatibilityPass,
            user_seen: false,
            realname: None,
            pending_nickname: None,
            reserved_nickname: None,
            commit_pending: false,
            unanswered_ping: None,
        })
    }

    /// Returns the current monotonic phase.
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

    /// Reports whether the keepalive coordinator is waiting for the exact
    /// PONG token issued by [`Self::tick`].
    #[must_use]
    pub fn has_outstanding_ping(&self) -> bool {
        self.ping_deadline().is_some()
    }

    /// Whether a line is the `PONG` to the last `PING` of [`Self::tick`].
    #[must_use]
    pub fn answers_ping(&self, message: &ParsedMessage) -> bool {
        let token = self
            .unanswered_ping
            .as_ref()
            .map(|ping| ping.token.as_str());
        message.command() == "PONG" && token.is_some() && single_parameter(message) == token
    }

    /// Borrows negotiated bare capabilities for the registered-session handoff.
    #[must_use]
    pub fn enabled_capabilities(&self) -> &[String] {
        self.cap.enabled_names()
    }

    /// Borrows the negotiated capability state for registered-session
    /// rendering. The wire owner remains the only authority that can mutate
    /// this state.
    #[must_use]
    pub const fn capability_state(&self) -> &CapabilityState {
        &self.cap
    }

    /// Processes one line at a monotonic millisecond tick. After a line that breaks the stream
    /// nothing else can be read, so the connection ends. Lines that come
    /// [while the registration is decided](Self::is_committing) have to be kept back.
    pub fn message(
        &mut self,
        message: ParsedMessage,
        now: u64,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Closing || self.phase == RegistrationPhase::Closed {
            return Ok(Vec::new());
        }
        if let Some(actions) = self.expire_before_input(now, None)? {
            return Ok(actions);
        }
        if self.commit_pending && !is_last_line(&message) {
            return Err(RegistrationError::InvalidCommand);
        }
        self.last_complete_message = now;
        if let Some(end) = end_of_stream(&message) {
            return self.begin_close(end);
        }
        if self.phase == RegistrationPhase::Negotiating
            && message.fault().is_none()
            && !is_negotiating_command(message.command())
        {
            let actions = one_action(RegistrationAction::NotRegistered)?;
            return Ok(actions);
        }
        let command = match parse_registration_command(&message, self.access_policy) {
            Err(
                RegistrationGrammarError::InvalidArgument | RegistrationGrammarError::InputTooLong,
            ) if message.command() == "NICK" => return erroneous_nickname(&message),
            command => command?,
        };
        if command == RegistrationCommand::Quit {
            return self.begin_close(ConnectionEnd::Quit(quit_reason(&message)?));
        }
        if self.phase == RegistrationPhase::Registered {
            return self.registered_message(message, command, advertised);
        }
        self.negotiating_message(message, command, advertised)
    }

    /// Applies current external results and releases accepted stale nickname leases.
    pub fn event(
        &mut self,
        event: RegistrationEvent,
        now: u64,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if event == RegistrationEvent::TransportClosed {
            return self.finish_transport_close();
        }
        if matches!(
            self.phase,
            RegistrationPhase::Closing | RegistrationPhase::Closed
        ) {
            return Ok(Vec::new());
        }
        let stale_accepted_nickname = match event {
            RegistrationEvent::NicknameReserved {
                generation,
                accepted: true,
            } if !self.owns_nickname_generation(generation) => Some(generation),
            _ => None,
        };
        if let Some(actions) = self.expire_before_input(now, stale_accepted_nickname)? {
            return Ok(actions);
        }
        match event {
            RegistrationEvent::NicknameReserved {
                generation,
                accepted,
            } => self.nickname_reserved(generation, accepted),
            RegistrationEvent::AccessTokenChecked {
                generation,
                accepted,
            } => self.access_token_checked(generation, accepted),
            RegistrationEvent::RegistrationCommitted {
                generation,
                outcome,
            } => self.registration_committed(generation, outcome),
            RegistrationEvent::LoginAnswered { attempt, answer } => {
                Ok(login_actions(self.login.answer(attempt, answer)))
            }
            RegistrationEvent::TransportClosed => self.finish_transport_close(),
        }
    }

    fn nickname_reserved(
        &mut self,
        generation: u64,
        accepted: bool,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Registered {
            return Ok(Vec::new());
        }
        if !self
            .pending_nickname
            .as_ref()
            .is_some_and(|reservation| reservation.generation == generation)
        {
            if accepted && !self.owns_nickname_generation(generation) {
                return one_action(RegistrationAction::ReleaseNickname { generation });
            }
            return Ok(Vec::new());
        }
        if !accepted {
            // A client chooses its next nickname from this reply; silence leaves it waiting
            // for the registration deadline.
            let refused = self.pending_nickname.take();
            let mut actions = self.try_commit()?;
            if let Some(refused) = refused {
                actions
                    .try_reserve(1)
                    .map_err(|_| RegistrationError::AllocationFailed)?;
                actions.insert(
                    0,
                    RegistrationAction::NicknameInUse(refused.nickname.clone()),
                );
            }
            return Ok(actions);
        }
        let reservation = self
            .pending_nickname
            .take()
            .ok_or(RegistrationError::InvalidNickname)?;
        self.reserved_nickname = Some(reservation);
        self.try_commit()
    }

    fn access_token_checked(
        &mut self,
        generation: u64,
        accepted: bool,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if Some(generation) != self.token_generation {
            return Ok(Vec::new());
        }
        if !accepted {
            return self.begin_close(ConnectionEnd::WrongAccessToken);
        }
        self.access_token_accepted = true;
        match self.try_commit() {
            Ok(actions) => {
                self.token_generation = None;
                Ok(actions)
            }
            Err(error) => {
                self.access_token_accepted = false;
                Err(error)
            }
        }
    }

    fn registration_committed(
        &mut self,
        generation: u64,
        outcome: RegistrationOutcome,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if Some(generation) != self.commit_generation || !self.commit_pending {
            return Ok(Vec::new());
        }
        match outcome {
            RegistrationOutcome::Registered => self.registered(),
            RegistrationOutcome::NicknameInUse => self.nickname_lost(),
            RegistrationOutcome::Refused => self.begin_close(ConnectionEnd::RegistrationRefused),
        }
    }

    /// Goes back to choosing a nickname.
    fn nickname_lost(&mut self) -> Result<Vec<RegistrationAction>, RegistrationError> {
        let lost = self
            .reserved_nickname
            .take()
            .ok_or(RegistrationError::InvalidNickname)?;
        self.commit_pending = false;
        self.commit_generation = None;
        let mut actions = action_buffer(2)?;
        actions.push(RegistrationAction::ReleaseNickname {
            generation: lost.generation,
        });
        actions.push(RegistrationAction::NicknameInUse(lost.nickname.clone()));
        Ok(actions)
    }

    fn registered(&mut self) -> Result<Vec<RegistrationAction>, RegistrationError> {
        let mut actions = action_buffer(1)?;
        actions.push(RegistrationAction::WelcomeBurst);
        let transferred_nickname = self
            .reserved_nickname
            .take()
            .ok_or(RegistrationError::InvalidNickname)?;
        drop(transferred_nickname);
        self.commit_pending = false;
        self.commit_generation = None;
        self.phase = RegistrationPhase::Registered;
        Ok(actions)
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

    /// Applies registration and keepalive deadlines.
    pub fn tick(
        &mut self,
        now: u64,
        ping_token: Option<&str>,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Negotiating && now >= self.deadline {
            return self.begin_close(ConnectionEnd::RegistrationTimeout);
        }
        if self.phase != RegistrationPhase::Registered {
            return Ok(Vec::new());
        }
        if self.ping_deadline().is_some_and(|deadline| now >= deadline) {
            return self.begin_close(ConnectionEnd::PingTimeout);
        }
        let idle_deadline = self
            .last_complete_message
            .checked_add(KEEPALIVE_IDLE_MILLIS)
            .ok_or(RegistrationError::Overflow)?;
        if !self.has_outstanding_ping() && now >= idle_deadline {
            let token = validate_ping_token(ping_token)?;
            let deadline = now
                .checked_add(KEEPALIVE_PONG_MILLIS)
                .ok_or(RegistrationError::Overflow)?;
            let stored_token = copy_string(&token)?;
            let mut actions = action_buffer(1)?;
            self.unanswered_ping = Some(UnansweredPing {
                token: Zeroizing::new(stored_token),
                deadline: Some(deadline),
            });
            actions.push(RegistrationAction::Ping(token));
            return Ok(actions);
        }
        Ok(Vec::new())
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
        match command {
            RegistrationCommand::Cap(command) => self.cap_message(command, &message, advertised),
            RegistrationCommand::Pass => self.pass_message(&mut message),
            RegistrationCommand::Nick => self.nick_message(&message),
            RegistrationCommand::User => self.user_message(&message),
            RegistrationCommand::Ping => {
                one_action(RegistrationAction::Pong(reflected_payload(&message)?))
            }
            RegistrationCommand::Pong => {
                self.accept_pong(&message);
                Ok(Vec::new())
            }
            RegistrationCommand::Authenticate => {
                Ok(login_actions(self.login_message(&message, advertised)))
            }
            RegistrationCommand::PostRegistration(_) => {
                one_action(RegistrationAction::NotRegistered)
            }
            RegistrationCommand::Quit => Ok(Vec::new()),
        }
    }

    fn registered_message(
        &mut self,
        message: ParsedMessage,
        command: RegistrationCommand,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        match command {
            RegistrationCommand::Cap(command) => self.cap_message(command, &message, advertised),
            RegistrationCommand::Ping => {
                one_action(RegistrationAction::Pong(reflected_payload(&message)?))
            }
            RegistrationCommand::Pong => {
                self.accept_pong(&message);
                Ok(Vec::new())
            }
            RegistrationCommand::Pass
            | RegistrationCommand::User
            | RegistrationCommand::Authenticate => {
                one_action(RegistrationAction::AlreadyRegistered)
            }
            RegistrationCommand::Nick => one_action(RegistrationAction::ForwardRegisteredCommand(
                RegisteredCommandHandoff::new(RegisteredCommandKind::Nickname, message),
            )),
            RegistrationCommand::PostRegistration(kind) => {
                self.require_command_capabilities(kind)?;
                one_action(RegistrationAction::ForwardRegisteredCommand(
                    RegisteredCommandHandoff::new(RegisteredCommandKind::Public(kind), message),
                ))
            }
            RegistrationCommand::Quit => Ok(Vec::new()),
        }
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

    fn expire_before_input(
        &mut self,
        now: u64,
        stale_accepted_nickname: Option<u64>,
    ) -> Result<Option<Vec<RegistrationAction>>, RegistrationError> {
        let end = if self.phase == RegistrationPhase::Negotiating && now >= self.deadline {
            ConnectionEnd::RegistrationTimeout
        } else if self.phase == RegistrationPhase::Registered
            && self.ping_deadline().is_some_and(|deadline| now >= deadline)
        {
            ConnectionEnd::PingTimeout
        } else {
            return Ok(None);
        };
        self.begin_close_with_stale_reservation(end, stale_accepted_nickname)
            .map(Some)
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
        match (offered, single_parameter(message)) {
            (Some(offered), Some(parameter)) => self.login.receive(parameter, offered),
            _ => vec![SaslAction::Numeric(SaslNumeric::Failed)],
        }
    }

    fn cap_message(
        &mut self,
        command: RegistrationCapCommand,
        message: &ParsedMessage,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        match command {
            RegistrationCapCommand::ListSupported => self.cap_ls_message(message, advertised),
            RegistrationCapCommand::Request => self.cap_request_message(message, advertised),
            RegistrationCapCommand::ListEnabled => one_action(RegistrationAction::CapabilityList {
                tokens: self.cap.list()?,
            }),
            RegistrationCapCommand::End => self.cap_end_message(),
        }
    }

    fn cap_ls_message(
        &mut self,
        message: &ParsedMessage,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        let version = message.parameters().get(1);
        let knows_302 = version.is_some_and(|version| is_302_or_later(version));
        one_action(RegistrationAction::CapabilityLs {
            tokens: self.cap.ls(knows_302, advertised)?,
            multiline: knows_302,
        })
    }

    fn cap_request_message(
        &mut self,
        message: &ParsedMessage,
        advertised: &CapabilityProfile,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        let request = message
            .parameters()
            .get(1)
            .ok_or(RegistrationError::InvalidCommand)?;
        let mut actions = action_buffer(2)?;
        let reply = self.cap.request(request, advertised)?;
        actions.push(RegistrationAction::CapabilityRequest(reply));
        if !self.cap.enabled("sasl") {
            // Whoever gives the capability back also gives up the login.
            actions.extend(login_actions(self.login.abort()));
        }
        Ok(actions)
    }

    fn cap_end_message(&mut self) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Registered {
            return Ok(Vec::new());
        }
        self.cap.end()?;
        let mut actions = login_actions(self.login.abort());
        actions.extend(self.try_commit()?);
        Ok(actions)
    }

    fn pass_message(
        &mut self,
        message: &mut ParsedMessage,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.pass_seen || self.user_seen {
            return one_action(RegistrationAction::AlreadyRegistered);
        }
        let token = message
            .take_parameter(0)
            .ok_or(RegistrationError::InvalidRegistrationField)?;
        let token = Zeroizing::new(token);
        match self.access_policy {
            AccessTokenPolicy::IgnoreCompatibilityPass => {
                self.pass_seen = true;
                Ok(Vec::new())
            }
            AccessTokenPolicy::RequireConfiguredToken => {
                let Ok(decoded) = CanonicalBase64Url::parse(token.as_str(), 32, 32) else {
                    return self.begin_close(ConnectionEnd::WrongAccessToken);
                };
                let token = SecretBytes::new(decoded.as_bytes())?;
                let mut actions = action_buffer(1)?;
                let generation = self.fresh_generation()?;
                self.pass_seen = true;
                self.token_generation = Some(generation);
                actions.push(RegistrationAction::CheckAccessToken { generation, token });
                Ok(actions)
            }
        }
    }

    fn nick_message(
        &mut self,
        message: &ParsedMessage,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        let nickname = single_parameter(message).ok_or(RegistrationError::InvalidNickname)?;
        let parsed = Nickname::parse(nickname).map_err(|_| RegistrationError::InvalidNickname)?;
        let pending_nickname = copy_string(parsed.presentation())?;
        let action_nickname = copy_string(parsed.presentation())?;
        let pending_generation = self
            .pending_nickname
            .as_ref()
            .map(|reservation| reservation.generation);
        let previous_generation = self
            .reserved_nickname
            .as_ref()
            .map(|reservation| reservation.generation);
        let action_count = 1_usize
            .checked_add(usize::from(pending_generation.is_some()))
            .ok_or(RegistrationError::Overflow)?;
        let mut actions = action_buffer(action_count)?;
        let generation = self.fresh_generation()?;
        if let Some(generation) = pending_generation {
            actions.push(RegistrationAction::CancelNicknameReservation { generation });
        }
        match previous_generation {
            Some(previous_generation) => actions.push(RegistrationAction::ReplaceNickname {
                generation,
                previous_generation,
                nickname: action_nickname,
            }),
            None => actions.push(RegistrationAction::ReserveNickname {
                generation,
                nickname: action_nickname,
            }),
        }
        self.pending_nickname = Some(NicknameReservation::new(generation, pending_nickname));
        Ok(actions)
    }

    fn user_message(
        &mut self,
        message: &ParsedMessage,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.user_seen {
            return one_action(RegistrationAction::AlreadyRegistered);
        }
        let [_, _, _, realname] = message.parameters() else {
            return Err(RegistrationError::InvalidRegistrationField);
        };
        let realname = strip_controls(realname)?;
        if realname.len() > 64 {
            return Err(RegistrationError::InvalidRegistrationField);
        }
        DisplayName::prepare(&realname).map_err(|_| RegistrationGrammarError::InvalidArgument)?;
        self.user_seen = true;
        self.realname = Some(realname);
        let result = self.try_commit();
        if result.is_err() {
            self.user_seen = false;
            zeroize_option(&mut self.realname);
        }
        result
    }

    fn try_commit(&mut self) -> Result<Vec<RegistrationAction>, RegistrationError> {
        let is_named =
            self.user_seen && self.pending_nickname.is_none() && self.reserved_nickname.is_some();
        if !is_named || self.commit_pending {
            return Ok(Vec::new());
        }
        if !self.access_token_accepted && self.token_generation.is_none() {
            // The token has to come before `USER`, so it does not come any more.
            return self.begin_close(ConnectionEnd::WrongAccessToken);
        }
        if !self.access_token_accepted || self.cap.blocks_registration() {
            return Ok(Vec::new());
        }
        let reservation = self
            .reserved_nickname
            .as_ref()
            .ok_or(RegistrationError::InvalidNickname)?;
        let nickname_reservation_generation = reservation.generation;
        let nickname = copy_string(&reservation.nickname)?;
        let realname = copy_string(
            self.realname
                .as_deref()
                .ok_or(RegistrationError::InvalidRegistrationField)?,
        )?;
        let mut actions = action_buffer(1)?;
        let generation = self.fresh_generation()?;
        self.commit_generation = Some(generation);
        self.commit_pending = true;
        actions.push(RegistrationAction::CommitRegistration {
            generation,
            nickname_reservation_generation,
            nickname,
            realname,
        });
        Ok(actions)
    }

    fn fresh_generation(&mut self) -> Result<u64, RegistrationError> {
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .ok_or(RegistrationError::Overflow)?;
        Ok(self.next_generation)
    }

    fn accept_pong(&mut self, message: &ParsedMessage) {
        if self.answers_ping(message) {
            self.unanswered_ping = None;
        }
    }

    fn owns_nickname_generation(&self, generation: u64) -> bool {
        self.pending_nickname
            .as_ref()
            .is_some_and(|reservation| reservation.generation == generation)
            || self
                .reserved_nickname
                .as_ref()
                .is_some_and(|reservation| reservation.generation == generation)
    }

    fn begin_close(
        &mut self,
        end: ConnectionEnd,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        self.begin_close_with_stale_reservation(end, None)
    }

    fn begin_close_with_stale_reservation(
        &mut self,
        end: ConnectionEnd,
        stale_accepted_nickname: Option<u64>,
    ) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Closing || self.phase == RegistrationPhase::Closed {
            return Ok(Vec::new());
        }
        let stale_accepted_nickname = stale_accepted_nickname
            .filter(|generation| !self.owns_nickname_generation(*generation));
        let action_count = 1_usize
            .checked_add(usize::from(self.pending_nickname.is_some()))
            .and_then(|count| count.checked_add(usize::from(self.reserved_nickname.is_some())))
            .and_then(|count| count.checked_add(usize::from(stale_accepted_nickname.is_some())))
            .ok_or(RegistrationError::Overflow)?;
        let mut actions = action_buffer(action_count)?;
        self.push_nickname_cleanup_actions(&mut actions);
        if let Some(generation) = stale_accepted_nickname {
            actions.push(RegistrationAction::ReleaseNickname { generation });
        }
        actions.push(RegistrationAction::Close(end));
        self.token_generation = None;
        self.commit_generation = None;
        self.login = SaslExchange::default();
        self.commit_pending = false;
        self.pending_nickname = None;
        self.reserved_nickname = None;
        zeroize_option(&mut self.realname);
        self.unanswered_ping = None;
        self.phase = RegistrationPhase::Closing;
        Ok(actions)
    }

    fn push_nickname_cleanup_actions(&self, actions: &mut Vec<RegistrationAction>) {
        if let Some(reservation) = &self.pending_nickname {
            actions.push(RegistrationAction::CancelNicknameReservation {
                generation: reservation.generation,
            });
        }
        if let Some(reservation) = &self.reserved_nickname {
            actions.push(RegistrationAction::ReleaseNickname {
                generation: reservation.generation,
            });
        }
    }

    fn finish_transport_close(&mut self) -> Result<Vec<RegistrationAction>, RegistrationError> {
        if self.phase == RegistrationPhase::Closed {
            return Ok(Vec::new());
        }
        let action_count = usize::from(self.pending_nickname.is_some())
            .checked_add(usize::from(self.reserved_nickname.is_some()))
            .ok_or(RegistrationError::Overflow)?;
        let mut actions = action_buffer(action_count)?;
        self.push_nickname_cleanup_actions(&mut actions);
        self.token_generation = None;
        self.commit_generation = None;
        self.login = SaslExchange::default();
        self.commit_pending = false;
        self.pending_nickname = None;
        self.reserved_nickname = None;
        zeroize_option(&mut self.realname);
        self.unanswered_ping = None;
        self.phase = RegistrationPhase::Closed;
        Ok(actions)
    }
}

impl Drop for RegistrationState {
    fn drop(&mut self) {
        zeroize_option(&mut self.realname);
        self.pending_nickname = None;
        self.reserved_nickname = None;
    }
}

fn zeroize_option(value: &mut Option<String>) {
    if let Some(mut owned) = value.take() {
        owned.zeroize();
    }
}

fn single_parameter(message: &ParsedMessage) -> Option<&str> {
    match message.parameters() {
        [only] => Some(only),
        _ => None,
    }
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

fn strip_controls(value: &str) -> Result<String, RegistrationError> {
    let mut stripped = String::new();
    stripped
        .try_reserve_exact(value.len())
        .map_err(|_| RegistrationError::AllocationFailed)?;
    stripped.extend(value.chars().filter(|character| !character.is_control()));
    Ok(stripped)
}

fn reflected_payload(message: &ParsedMessage) -> Result<String, RegistrationError> {
    copy_string(single_parameter(message).unwrap_or_default())
}

fn quit_reason(message: &ParsedMessage) -> Result<String, RegistrationError> {
    copy_string(single_parameter(message).unwrap_or("Client Quit"))
}

/// Names the requested nickname, cut to the length of a nickname so that it
/// always fits the reply. One that would need a colon cannot stand there.
fn erroneous_nickname(
    message: &ParsedMessage,
) -> Result<Vec<RegistrationAction>, RegistrationError> {
    let requested = message.parameters().first();
    let requested = requested
        .filter(|name| !needs_colon(name))
        .map_or("*", String::as_str);
    let end = requested.floor_char_boundary(MAX_NICKNAME_BYTES);
    let shown = copy_string(requested.get(..end).unwrap_or("*"))?;
    one_action(RegistrationAction::NicknameErroneous(shown))
}

fn validate_ping_token(token: Option<&str>) -> Result<String, RegistrationError> {
    let token = token.ok_or(RegistrationError::InvalidRegistrationField)?;
    if token.len() != 22
        || !token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(RegistrationError::InvalidRegistrationField);
    }
    copy_string(token)
}

fn login_actions(actions: Vec<SaslAction>) -> Vec<RegistrationAction> {
    actions.into_iter().map(RegistrationAction::Login).collect()
}

fn copy_string(value: &str) -> Result<String, RegistrationError> {
    let mut owned = String::new();
    owned
        .try_reserve_exact(value.len())
        .map_err(|_| RegistrationError::AllocationFailed)?;
    owned.push_str(value);
    Ok(owned)
}

fn action_buffer(capacity: usize) -> Result<Vec<RegistrationAction>, RegistrationError> {
    let mut actions = Vec::new();
    actions
        .try_reserve_exact(capacity)
        .map_err(|_| RegistrationError::AllocationFailed)?;
    Ok(actions)
}

fn one_action(action: RegistrationAction) -> Result<Vec<RegistrationAction>, RegistrationError> {
    let mut actions = action_buffer(1)?;
    actions.push(action);
    Ok(actions)
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::io;

    use super::{
        AccessTokenPolicy, KEEPALIVE_IDLE_MILLIS, RegistrationAction, RegistrationError,
        RegistrationPhase, RegistrationState,
    };
    use crate::{CapabilityProfile, FramedLine, RegistrationGrammarError, parse_message};

    #[test]
    fn grammar_rejection_refreshes_complete_message_activity() -> Result<(), Box<dyn Error>> {
        let advertised = CapabilityProfile::new(Vec::new())?;
        let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
        state.phase = RegistrationPhase::Registered;
        let received_at = 7;
        let malformed = parse_message(FramedLine::new("CAP")?)?
            .ok_or_else(|| io::Error::other("missing parsed message"))?;

        assert_eq!(
            state.message(malformed, received_at, &advertised).err(),
            Some(RegistrationError::Grammar(
                RegistrationGrammarError::NeedMoreParameters
            ))
        );
        assert!(
            state
                .tick(received_at + KEEPALIVE_IDLE_MILLIS - 1, None)?
                .is_empty()
        );
        assert!(matches!(
            state
                .tick(
                    received_at + KEEPALIVE_IDLE_MILLIS,
                    Some("ABCDEFGHIJKLMNOPQRSTUV")
                )?
                .as_slice(),
            [RegistrationAction::Ping(token)] if token == "ABCDEFGHIJKLMNOPQRSTUV"
        ));
        Ok(())
    }

    #[test]
    fn a_client_that_is_heard_need_not_answer_a_ping_from_before() -> Result<(), Box<dyn Error>> {
        const TOKEN: Option<&str> = Some("ABCDEFGHIJKLMNOPQRSTUV");
        let mut state = RegistrationState::new(0, AccessTokenPolicy::IgnoreCompatibilityPass)?;
        state.phase = RegistrationPhase::Registered;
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
}

#[cfg(test)]
mod display_tests {
    use super::RegistrationError;

    #[test]
    fn every_discriminant_renders_a_distinct_message() {
        let variants = [
            RegistrationError::InvalidCommand,
            RegistrationError::InvalidNickname,
            RegistrationError::InvalidRegistrationField,
            RegistrationError::Capability(super::CapError::InvalidState),
            RegistrationError::Grammar(super::RegistrationGrammarError::UnknownCommand),
            RegistrationError::Overflow,
            RegistrationError::AllocationFailed,
        ];
        let rendered: Vec<String> = variants.iter().map(ToString::to_string).collect();
        assert!(rendered.iter().all(|text| !text.is_empty()));
        let mut unique = rendered.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), rendered.len(), "{rendered:?}");
    }
}
