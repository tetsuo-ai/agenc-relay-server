//! How a client gets its nickname and its session, and how it loses them.
//!
//! The node that keeps the state opens sessions, for its own clients as well as for those of its
//! edges.

use agenc_relay_client_wire::{RegistrationEvent, RegistrationOutcome, WireMessage};
use agenc_relay_domain::federation::{MutationContext, SessionHideKind};
use agenc_relay_domain::{
    DisplayNameValue, DomainError, MutationPlan, NicknameValue, SessionSeed, SessionState,
};
use agenc_relay_types::{Generation, PublicCloak, ServerId, SessionId, UserId};

use super::line::ClientLine;
use super::login::Login;
use super::{ActionStep, ConnectionState, NicknameLease, RegistrationRouter};
use crate::RuntimeError;
use crate::accounts::AcceptedLogin;
use crate::connection::ConnectionGeneration;
use crate::mutation_render::render_ended_sessions;
use crate::observe::metrics::ResultClass;
use crate::state_core::fanout::FanoutRequest;
use crate::state_core::session::{BoundSession, MAX_ENDED};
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

/// Plans a session. `BadState` means that the nickname is taken. After any other error the client
/// cannot have a session.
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
            None => Generation::new(0).map_err(|_| DomainError::Overflow)?,
        },
        nickname: NicknameValue::parse(newcomer.nickname)?,
        display_name: DisplayNameValue::prepare(newcomer.realname)?,
        public_cloak: random_cloak(context).map_err(unavailable)?,
        created_at_utc: now,
        revision: context.domain().revision(),
    };
    let plan = context.domain().plan_session_opened(seed)?;
    let fanout = render_ended_sessions(context, &plan, SessionHideKind::SessionReplaced)
        .map_err(unavailable)?;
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

/// A session that is over and still has to be deleted.
pub(super) struct PendingClosure {
    bound: BoundSession,
    ending: Ending,
}

/// Why a session is over.
enum Ending {
    /// The client left with these words, or its connection ended.
    Left(String),
    /// An operator wants it. The client is still connected to its edge.
    Removed,
}

/// The sessions of the clients that were connected when the last run stopped. Their connections are
/// gone.
pub(super) struct LostSessions {
    users: Vec<UserId>,
    /// How many of them the next batch may end.
    at_once: usize,
}

impl LostSessions {
    pub(super) const fn none() -> Self {
        Self {
            users: Vec::new(),
            at_once: MAX_ENDED,
        }
    }

    /// Storage has taken a batch. The next one may be larger.
    pub(super) fn end_more(&mut self) {
        self.at_once = self.at_once.saturating_mul(2).min(MAX_ENDED);
    }

    /// Storage has refused a batch. The next one is smaller, in case it was too large.
    pub(super) fn end_fewer(&mut self) {
        self.at_once = (self.at_once.min(self.users.len()) / 2).max(1);
    }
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
            Some(RegistrationOutcome::Refused)
        } else if self.edge.is_some() {
            self.ask_for_session(context, connection, state, &commit, line)?
        } else {
            self.open_session(context, connection, state, &commit, line)?
        };
        let Some(outcome) = refusal else {
            return Ok(ActionStep::Continue);
        };
        line.record(ResultClass::Rejected);
        state.report(
            context,
            RegistrationEvent::RegistrationCommitted {
                generation,
                outcome,
            },
        )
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
    ) -> Result<Option<RegistrationOutcome>, RuntimeError> {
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
            Err(DomainError::BadState) => return Ok(Some(RegistrationOutcome::NicknameInUse)),
            Err(_) => return Ok(Some(RegistrationOutcome::Refused)),
        };
        let bound = session.bound;
        let capabilities = state.registration.capability_state().try_clone();
        let capabilities = capabilities.map_err(|_| RuntimeError::MemoryExhausted)?;
        context
            .sessions_mut()
            .bind_session(connection, bound, capabilities)?;
        let origin = StagedOrigin::silent(connection).with_observation(line.hand_over());
        let staged = context.stage_durable(session.plan, session.fanout, Some(origin));
        if !matches!(staged, Ok(StageAccepted::Staged)) {
            context.sessions_mut().unbind_session(connection, bound)?;
            return Ok(Some(RegistrationOutcome::Refused));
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
                self.queue_session_close(context, pending.bound, "connection closed");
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
        let outcome = RegistrationOutcome::Refused;
        self.end_registration(context, generation, pending.event_generation, outcome);
        true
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
            state.registration.event(committed, now)
        });
        self.drain_local_join_seeds(context);
        self.ready.push_back(connection);
    }

    /// Keeps a nickname for a client until it has a session. An edge knows only the nicknames that
    /// its own clients ask for. Its coordinator judges when it opens the session.
    pub(super) fn reserve_nickname(
        &mut self,
        context: &StateCoreContext,
        connection: ConnectionGeneration,
        state: &mut ConnectionState,
        generation: u64,
        nickname: &str,
        line: &mut ClientLine,
    ) -> Result<ActionStep, RuntimeError> {
        let nickname = NicknameValue::parse(nickname).map_err(|_| RuntimeError::InvalidValue)?;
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
            state.lease = Some(NicknameLease {
                generation,
                nickname,
            });
        } else {
            line.record(ResultClass::Rejected);
        }
        let reserved = RegistrationEvent::NicknameReserved {
            generation,
            accepted,
        };
        state.report(context, reserved)
    }

    pub(super) fn release_matching_lease(
        &mut self,
        connection: ConnectionGeneration,
        state: &mut ConnectionState,
        generation: u64,
    ) {
        let lease = state.lease.as_ref();
        if lease.is_some_and(|lease| lease.generation == generation) {
            self.release_lease(connection, state);
        }
    }

    pub(super) fn release_lease(
        &mut self,
        connection: ConnectionGeneration,
        state: &mut ConnectionState,
    ) {
        if let Some(lease) = state.lease.take()
            && self.leases.get(&lease.nickname) == Some(&connection)
        {
            self.leases.remove(&lease.nickname);
        }
    }

    /// Ends the session of a connection that is gone.
    pub(super) fn queue_session_close(
        &mut self,
        context: &mut StateCoreContext,
        bound: BoundSession,
        reason: &str,
    ) {
        self.pending_closures.push(PendingClosure {
            bound,
            ending: Ending::Left(reason.to_owned()),
        });
        self.retry_session_closes(context);
    }

    /// Ends the session of a user of an edge for an operator. `false` if there is none.
    pub(super) fn queue_removal(&mut self, context: &mut StateCoreContext, user: UserId) -> bool {
        let session = context.domain().session(user);
        let session = session.filter(|session| session.home_server_id() != self.config.server_id);
        let Some(session_id) = session.map(SessionState::session_id) else {
            return false;
        };
        self.pending_closures.push(PendingClosure {
            bound: BoundSession {
                session_id,
                user_id: user,
            },
            ending: Ending::Removed,
        });
        self.retry_session_closes(context);
        true
    }

    /// Ends the sessions that suspended accounts have on edges. The last run may have stored a
    /// suspension and not come to them.
    pub(super) fn remove_suspended(&mut self, context: &mut StateCoreContext) {
        let Ok(now) = context.utc_now() else {
            return;
        };
        let domain = context.domain();
        let is_suspended = |user: &UserId| {
            let account = domain.session(*user).and_then(SessionState::account_id);
            account.is_some_and(|account| domain.account_is_suspended(account, now))
        };
        let users: Vec<UserId> = domain.session_user_ids().filter(is_suspended).collect();
        for user in users {
            self.queue_removal(context, user);
        }
    }

    /// Finds out who was connected when the last run stopped. The clients of edges may still be.
    pub(super) fn find_lost_sessions(&mut self, context: &StateCoreContext) {
        let domain = context.domain();
        let is_lost = |user: &UserId| {
            let home = domain.session(*user).map(SessionState::home_server_id);
            self.federation.is_none() || home == Some(self.config.server_id)
        };
        self.lost_sessions.users = domain.session_user_ids().filter(is_lost).collect();
    }

    /// Ends the next sessions that the last run has lost. Each batch leads to the next one, and the
    /// lines of clients wait meanwhile, so everybody can come back under the same nickname.
    fn end_lost_sessions(&mut self, context: &mut StateCoreContext) {
        let LostSessions { users, at_once } = &mut self.lost_sessions;
        users.retain(|user| context.domain().session(*user).is_some());
        let next: Vec<UserId> = users.iter().copied().take(*at_once).collect();
        if next.is_empty() || context.is_storing() {
            return;
        }
        let kind = SessionHideKind::TransportLost;
        if next.len() == 1 {
            context.tidy_up(|context| end_sessions(context, next, kind));
        } else {
            // If storage refuses these, fewer come next. So this needs no pause.
            let _ended = end_sessions(context, next, kind);
        }
    }

    /// Deletes the sessions that are over as soon as storage is free.
    pub(super) fn retry_session_closes(&mut self, context: &mut StateCoreContext) {
        self.end_lost_sessions(context);
        self.pending_closures.retain(|pending| {
            let user = pending.bound.user_id;
            if context.domain().session(user).is_none() {
                return false;
            }
            context.tidy_up(|context| match &pending.ending {
                Ending::Left(reason) => {
                    crate::channels::close_registered(context, pending.bound, reason);
                }
                Ending::Removed => {
                    let _ended =
                        end_sessions(context, vec![user], SessionHideKind::OperatorRemoved);
                }
            });
            context.domain().session(user).is_some()
        });
    }
}

/// Deletes sessions with one batch. If the client of one is still connected to an edge, the edge
/// tells it why and closes the connection.
fn end_sessions(
    context: &mut StateCoreContext,
    users: Vec<UserId>,
    kind: SessionHideKind,
) -> Result<(), RuntimeError> {
    let plan = context.domain().plan_sessions_disconnected(users);
    let plan = plan.map_err(|_| RuntimeError::InvalidValue)?;
    let fanout = render_ended_sessions(context, &plan, kind)?;
    context.set_mutation_context(MutationContext {
        hide_kind: Some(kind),
        ..MutationContext::default()
    });
    let _staged = context.stage_durable(plan, fanout, None);
    Ok(())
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
