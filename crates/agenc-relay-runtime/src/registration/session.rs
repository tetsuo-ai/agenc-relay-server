//! How a client gets its nickname and its session.
//!
//! The node that keeps the state opens sessions, for its own clients as well as for those of its
//! edges.

use agenc_relay_client_wire::{RegistrationEvent, RegistrationOutcome, WireMessage};
use agenc_relay_domain::federation::MutationContext;
use agenc_relay_domain::{DisplayNameValue, DomainError, MutationPlan, NicknameValue, SessionSeed};
use agenc_relay_types::{Generation, PublicCloak, ServerId, SessionId, UserId};

use super::line::ClientLine;
use super::login::Login;
use super::{ActionStep, ConnectionState, RegistrationRouter};
use crate::RuntimeError;
use crate::accounts::AcceptedLogin;
use crate::client_render::Unanswered;
use crate::connection::ConnectionGeneration;
use crate::mutation_render::render_ended_sessions;
use crate::observe::metrics::ResultClass;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::session::BoundSession;
use crate::state_core::{StageAccepted, StagedOrigin, StateCoreContext};

/// Who asks for a session.
pub(crate) struct Newcomer<'a> {
    /// The node that holds the connection.
    pub(crate) server: ServerId,
    pub(crate) nickname: &'a str,
    pub(crate) realname: &'a str,
    /// `None` for a guest.
    pub(crate) login: Option<AcceptedLogin>,
}

/// A session that is ready to be stored.
pub(crate) struct NewSession {
    pub(crate) bound: BoundSession,
    pub(crate) plan: MutationPlan,
    /// What the others hear if the session replaces an older one of the same device.
    pub(crate) fanout: FanoutRequest,
}

/// Why a client gets no session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoSession {
    /// Somebody else has the nickname. The client may take another one.
    NicknameInUse,
    /// The relay does not let the client in, and does not say why.
    NotAllowed,
    /// The relay could not judge, or cannot open a session now.
    Unanswered(Unanswered),
}

impl NoSession {
    pub(super) const fn outcome(self) -> RegistrationOutcome {
        match self {
            Self::NicknameInUse => RegistrationOutcome::NicknameInUse,
            Self::NotAllowed | Self::Unanswered(_) => RegistrationOutcome::Refused,
        }
    }
}

/// Plans a session. `BadState` means that the nickname is taken, and `Forbidden` that the account or
/// its device cannot have another session. After any other error it may work later.
pub(crate) fn plan_session(
    context: &mut StateCoreContext,
    newcomer: &Newcomer<'_>,
) -> Result<NewSession, DomainError> {
    let now = context
        .utc_now()
        .map_err(|_| DomainError::WallClockUnavailable)?;
    let login = newcomer.login;
    if login.is_some_and(|login| context.domain().account_is_suspended(login.account_id, now)) {
        return Err(DomainError::Forbidden);
    }
    let unavailable = |_: RuntimeError| DomainError::ServerBusy;
    let bound = BoundSession {
        session_id: SessionId::from_bytes(context.random().map_err(unavailable)?),
        user_id: UserId::from_bytes(context.random().map_err(unavailable)?),
    };
    let seed = SessionSeed {
        session_id: bound.session_id,
        user_id: bound.user_id,
        home_server_id: newcomer.server,
        account_id: login.map(|login| login.account_id),
        device: login.and_then(|login| login.device),
        account_session_generation: match login {
            Some(login) => login.generation,
            None => Generation::new(0),
        },
        nickname: NicknameValue::parse(newcomer.nickname)?,
        display_name: DisplayNameValue::prepare(newcomer.realname)?,
        public_cloak: random_cloak(context).map_err(unavailable)?,
        created_at_utc: now,
        revision: context.domain().revision(),
    };
    let plan = context.domain().plan_session_opened(seed);
    let plan = plan.map_err(|error| match error {
        DomainError::BadState => error,
        _ => DomainError::Forbidden,
    })?;
    let fanout =
        render_ended_sessions(context, &plan, &MutationContext::default()).map_err(unavailable)?;
    Ok(NewSession {
        bound,
        plan,
        fanout,
    })
}

/// What a client has sent to register.
pub(super) struct RegistrationCommit<'a> {
    pub(super) event_generation: u64,
    pub(super) nickname: &'a str,
    pub(super) realname: &'a str,
}

/// A client whose session waits for storage.
pub(super) struct PendingRegistration {
    event_generation: u64,
    pub(super) bound: BoundSession,
    nickname: String,
}

impl RegistrationRouter {
    /// Opens a session for a client that has sent everything. An edge asks its coordinator.
    pub(super) fn commit_registration(
        &mut self,
        context: &mut StateCoreContext,
        connection: ConnectionGeneration,
        state: &mut ConnectionState,
        commit: RegistrationCommit<'_>,
        line: &mut ClientLine,
    ) -> Result<ActionStep, RuntimeError> {
        let generation = commit.event_generation;
        let refusal = if state.login.is_none() && self.guest_is_refused(context, state, line)? {
            Some(NoSession::NotAllowed)
        } else if self.edge.is_some() {
            self.ask_for_session(context, connection, state, &commit)
        } else {
            self.open_session(context, connection, state, &commit, line)?
        };
        let Some(why) = refusal else {
            return Ok(ActionStep::Continue);
        };
        line.record(match why {
            NoSession::Unanswered(_) => ResultClass::Busy,
            NoSession::NicknameInUse | NoSession::NotAllowed => ResultClass::Rejected,
        });
        line.say_all(self.reason_for_no_session(state, why)?);
        let refused = RegistrationEvent::RegistrationCommitted {
            generation,
            outcome: why.outcome(),
        };
        Ok(state.report(context, refused))
    }

    /// What a client hears that gets no session, before its connection ends.
    fn reason_for_no_session(
        &self,
        state: &ConnectionState,
        why: NoSession,
    ) -> Result<Vec<WireMessage>, RuntimeError> {
        match why {
            NoSession::Unanswered(reason) => self.unanswered(state, "USER", reason),
            NoSession::NicknameInUse | NoSession::NotAllowed => Ok(Vec::new()),
        }
    }

    /// Whether this client may not come in without an account. Every node decides that for its own
    /// clients. The operator's rule stands and is not explained. While memory is short, guests are
    /// turned away for the moment and told that they need an account.
    fn guest_is_refused(
        &self,
        context: &mut StateCoreContext,
        state: &ConnectionState,
        line: &mut ClientLine,
    ) -> Result<bool, RuntimeError> {
        if !state.allow_guests {
            return Ok(true);
        }
        if !context
            .refresh_overload()
            .stops_guests_and_expensive_queries()
        {
            return Ok(false);
        }
        let text = "Only clients with an account can connect for now";
        let refusal = if state.has("standard-replies") {
            let prefix = &self.config.server_prefix;
            WireMessage::new(prefix, "FAIL", &["*", "REGISTRATION_REQUIRED"], Some(text))
                .map_err(|_| RuntimeError::InvalidValue)?
        } else {
            self.numeric(state, 263, &["USER"], text)?
        };
        line.say(refusal);
        Ok(true)
    }

    /// Hands a new session to storage. The result says why there is none.
    fn open_session(
        &mut self,
        context: &mut StateCoreContext,
        connection: ConnectionGeneration,
        state: &ConnectionState,
        commit: &RegistrationCommit<'_>,
        line: &mut ClientLine,
    ) -> Result<Option<NoSession>, RuntimeError> {
        let login = match state.login {
            Some(Login::Here(login)) => Some(login),
            Some(Login::AtCoordinator(_)) => return Err(RuntimeError::InvalidValue),
            None => None,
        };
        let newcomer = Newcomer {
            server: self.config.server_id,
            nickname: commit.nickname,
            realname: commit.realname,
            login,
        };
        let session = match plan_session(context, &newcomer) {
            Ok(session) => session,
            Err(DomainError::BadState) => return Ok(Some(NoSession::NicknameInUse)),
            Err(DomainError::Forbidden) => return Ok(Some(NoSession::NotAllowed)),
            Err(_) => return Ok(Some(NoSession::Unanswered(Unanswered::Busy))),
        };
        let bound = session.bound;
        let capabilities = state.registration.capability_state().clone();
        context
            .sessions_mut()
            .bind_session(connection, bound, capabilities)?;
        let origin = StagedOrigin::silent(connection).with_observation(line.hand_over());
        let staged = context.stage_durable(session.plan, session.fanout, Some(origin));
        if !matches!(staged, Ok(StageAccepted::Staged)) {
            context.sessions_mut().unbind_session(connection, bound)?;
            return Ok(Some(NoSession::Unanswered(Unanswered::Busy)));
        }
        self.pending_registrations.insert(
            connection,
            PendingRegistration {
                event_generation: commit.event_generation,
                bound,
                nickname: commit.nickname.to_owned(),
            },
        );
        Ok(None)
    }

    /// Welcomes the clients whose sessions are stored.
    pub(super) fn finish_registrations(&mut self, context: &mut StateCoreContext) {
        for (generation, pending) in std::mem::take(&mut self.pending_registrations) {
            let Some(state) = self.connections.get_mut(&generation) else {
                self.client_left(context, pending.bound.user_id, "connection closed");
                continue;
            };
            state.bound = Some(pending.bound);
            state.nickname = Some(pending.nickname);
            let outcome = RegistrationOutcome::Registered;
            self.end_registration(context, generation, pending.event_generation, outcome);
        }
    }

    /// Storage did not take the session of this client. `false` means that it had asked for none.
    pub(super) fn reject_pending_registration(
        &mut self,
        context: &mut StateCoreContext,
        generation: ConnectionGeneration,
    ) -> bool {
        let Some(pending) = self.pending_registrations.remove(&generation) else {
            return false;
        };
        let connection = context.sessions().connection(generation);
        if connection.is_some_and(|connection| connection.session() == Some(pending.bound)) {
            let sessions = context.sessions_mut();
            let _unbound = sessions.unbind_session(generation, pending.bound);
        }
        let why = NoSession::Unanswered(Unanswered::Busy);
        self.refuse_registration(context, generation, pending.event_generation, why);
        true
    }

    /// Ends a registration for which there is no session.
    pub(super) fn refuse_registration(
        &mut self,
        context: &mut StateCoreContext,
        connection: ConnectionGeneration,
        generation: u64,
        why: NoSession,
    ) {
        if let Some(state) = self.connections.get(&connection) {
            let reason = self.reason_for_no_session(state, why);
            let _sent = context.send_to(connection, reason.unwrap_or_default());
        }
        self.end_registration(context, connection, generation, why.outcome());
    }

    /// Lets a connection go on after it has been decided whether it is registered. The lines that
    /// the client has sent in the meantime can run then.
    pub(super) fn end_registration(
        &mut self,
        context: &mut StateCoreContext,
        connection: ConnectionGeneration,
        generation: u64,
        outcome: RegistrationOutcome,
    ) {
        let now = context.now().get();
        self.advance(context, connection, |state| {
            let committed = RegistrationEvent::RegistrationCommitted {
                generation,
                outcome,
            };
            Ok(state.registration.event(committed, now))
        });
        self.drain_local_join_seeds(context);
        self.ready.push_back(connection);
    }

    /// Keeps a nickname for a client until it has a session, in place of the one that is kept for it
    /// already. An edge knows only the nicknames that its own clients ask for. Its coordinator
    /// judges when it opens the session.
    pub(super) fn reserve_nickname(
        &mut self,
        context: &StateCoreContext,
        connection: ConnectionGeneration,
        state: &mut ConnectionState,
        requested: String,
        line: &mut ClientLine,
    ) -> Result<ActionStep, RuntimeError> {
        let nickname = NicknameValue::parse(&requested).map_err(|_| RuntimeError::InvalidValue)?;
        let login = match state.login {
            Some(Login::Here(login)) => Some(login),
            Some(Login::AtCoordinator(_)) | None => None,
        };
        let account = login.map(|login| login.account_id);
        let device = login.and_then(|login| login.device);
        let owner = self.leases.get(&nickname);
        let accepted = owner.is_none_or(|owner| *owner == connection)
            && context
                .domain()
                .nickname_is_free(&nickname, account, device);
        if accepted {
            self.release_lease(connection, state);
            self.leases.insert(nickname.clone(), connection);
            state.lease = Some(nickname);
        } else {
            line.record(ResultClass::Rejected);
        }
        let reserved = RegistrationEvent::NicknameReserved {
            nickname: requested,
            accepted,
        };
        Ok(state.report(context, reserved))
    }

    pub(super) fn release_lease(
        &mut self,
        connection: ConnectionGeneration,
        state: &mut ConnectionState,
    ) {
        if let Some(nickname) = state.lease.take()
            && self.leases.get(&nickname) == Some(&connection)
        {
            self.leases.remove(&nickname);
        }
    }
}

/// The address that the others see instead of the client's real one.
fn random_cloak(context: &mut StateCoreContext) -> Result<PublicCloak, RuntimeError> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let cloak: String = context
        .random::<26>()?
        .iter()
        .filter_map(|byte| ALPHABET.get(usize::from(byte % 32)))
        .copied()
        .map(char::from)
        .collect();
    let (user, host) = cloak
        .split_at_checked(10)
        .ok_or(RuntimeError::InvalidValue)?;
    PublicCloak::parse(user, host).map_err(|_| RuntimeError::InvalidValue)
}
