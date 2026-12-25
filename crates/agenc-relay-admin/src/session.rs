//! The relay's half of a session.

use agenc_relay_crypto::PublicKey;
use agenc_relay_types::{AdminPermissionSet, MonotonicTick, OperatorId};

use crate::answer::render_confirm;
use crate::line::AdminLine;
use crate::login::Login;
use crate::{
    AdminCloseReason, AdminCommand, AdminCommandTbs, AdminError, AdminPeer, AdminRefusal,
    AdminSessionId, ConfirmationToken, OperatorRegistry, RelayIdentity, SignedCommand,
};

/// How long an operator has to repeat a command, in milliseconds.
const CONFIRMATION_LIFETIME: u64 = 60_000;

/// What a line of the operator means for the relay.
pub enum AdminEvent {
    /// The operator is logged in. Answer it like a command with the verb [`crate::LOGIN_VERB`].
    LoggedIn {
        /// The operator.
        operator_id: OperatorId,
        /// What the operator may do.
        permissions: AdminPermissionSet,
    },
    /// The operator gave a command and may do so.
    Command(Box<AdminCommandEvent>),
    /// The command is not to be carried out. Answer it with the refusal.
    Refused {
        /// The verb of the command.
        verb: &'static str,
        /// Why.
        refusal: AdminRefusal,
    },
}

/// A command with a valid signature that the operator may give.
pub struct AdminCommandEvent {
    /// The command.
    pub command: AdminCommand,
    /// The same command as the operator signed it, for the audit log.
    pub signed: SignedCommand,
    /// Whether the operator has to repeat it first. Then change nothing, and answer with the line
    /// of [`AdminSession::issue_confirmation`].
    pub needs_confirmation: bool,
}

/// One administration connection as the relay sees it.
///
/// It reads the lines of the operator and says what they mean. The relay writes the answers with
/// [`crate::AdminReply::render`].
pub struct AdminSession {
    relay: RelayIdentity,
    session_id: AdminSessionId,
    peer: AdminPeer,
    state: State,
}

enum State {
    LoggedOut,
    LoggedIn(Operator),
    Closed(AdminCloseReason),
}

struct Operator {
    id: OperatorId,
    key: PublicKey,
    key_fingerprint: [u8; 32],
    permissions: AdminPermissionSet,
    next_counter: u64,
    pending: Option<PendingConfirmation>,
}

/// The one command that waits to be repeated. Whatever command comes next takes it away.
struct PendingConfirmation {
    token: ConfirmationToken,
    command: String,
    expires_at: MonotonicTick,
}

impl AdminSession {
    /// Starts a session. The session ID must be fresh random bytes.
    #[must_use]
    pub const fn new(relay: RelayIdentity, session_id: AdminSessionId, peer: AdminPeer) -> Self {
        Self {
            relay,
            session_id,
            peer,
            state: State::LoggedOut,
        }
    }

    /// Writes the first line of the connection.
    #[must_use]
    pub fn challenge_line(&self) -> String {
        self.session_id.render_challenge()
    }

    /// The operator who is logged in, with the current permissions.
    #[must_use]
    pub const fn operator(&self) -> Option<(OperatorId, AdminPermissionSet)> {
        match &self.state {
            State::LoggedIn(operator) => Some((operator.id, operator.permissions)),
            State::LoggedOut | State::Closed(_) => None,
        }
    }

    /// Takes one line of the operator, complete with its CRLF.
    ///
    /// After an error the session is over: send [`AdminCloseReason::last_line`] and close the
    /// connection.
    pub fn accept_line(
        &mut self,
        line: &[u8],
        now: MonotonicTick,
        registry: &OperatorRegistry,
    ) -> Result<AdminEvent, AdminCloseReason> {
        let result = match &mut self.state {
            State::LoggedOut => self.log_in(line, registry),
            State::LoggedIn(operator) => {
                operator.accept_command(self.relay, self.session_id, line, now)
            }
            State::Closed(reason) => Err(*reason),
        };
        if let Err(reason) = &result {
            self.state = State::Closed(*reason);
        }
        result
    }

    fn log_in(
        &mut self,
        line: &[u8],
        registry: &OperatorRegistry,
    ) -> Result<AdminEvent, AdminCloseReason> {
        let login = Login::parse(line).map_err(|_| AdminCloseReason::MalformedLine)?;
        let key_fingerprint = login.key.fingerprint();
        let record = registry
            .select(&key_fingerprint, &self.peer)
            .ok_or(AdminCloseReason::UnknownOperator)?;
        login
            .verify(self.relay, self.session_id, self.peer.transport())
            .map_err(|_| AdminCloseReason::WrongLogin)?;
        self.state = State::LoggedIn(Operator {
            id: record.operator_id,
            key: login.key,
            key_fingerprint,
            permissions: record.permissions,
            next_counter: 0,
            pending: None,
        });
        Ok(AdminEvent::LoggedIn {
            operator_id: record.operator_id,
            permissions: record.permissions,
        })
    }

    /// Asks the operator to repeat a command that needs a confirmation.
    ///
    /// The token must be fresh random bytes. It is good for this command alone, for one minute,
    /// and only as the next command. The result is the line to send.
    pub fn issue_confirmation(
        &mut self,
        token: ConfirmationToken,
        now: MonotonicTick,
        event: &AdminCommandEvent,
    ) -> Result<String, AdminError> {
        let State::LoggedIn(operator) = &mut self.state else {
            return Err(AdminError::State);
        };
        if !event.needs_confirmation {
            return Err(AdminError::State);
        }
        let line = render_confirm(event.command.verb(), &token);
        operator.pending = Some(PendingConfirmation {
            token,
            command: event.signed.tbs.command.clone(),
            expires_at: now
                .checked_add(CONFIRMATION_LIFETIME)
                .map_err(|_| AdminError::State)?,
        });
        Ok(line)
    }

    /// Applies changed operator records. The result tells whether the session may go on.
    ///
    /// An operator who may still log in the same way stays, with the new permissions and without
    /// a pending confirmation.
    pub fn reconcile_authority(&mut self, registry: &OperatorRegistry) -> bool {
        let operator = match &mut self.state {
            State::LoggedOut => return true,
            State::LoggedIn(operator) => operator,
            State::Closed(_) => return false,
        };
        match registry.select(&operator.key_fingerprint, &self.peer) {
            Some(record) if record.operator_id == operator.id => {
                operator.permissions = record.permissions;
                operator.pending = None;
                true
            }
            _ => {
                self.state = State::Closed(AdminCloseReason::Revoked);
                false
            }
        }
    }
}

impl Operator {
    fn accept_command(
        &mut self,
        relay: RelayIdentity,
        session_id: AdminSessionId,
        line: &[u8],
        now: MonotonicTick,
    ) -> Result<AdminEvent, AdminCloseReason> {
        let line = AdminLine::parse(line).map_err(|_| AdminCloseReason::MalformedLine)?;
        if line.counter != self.next_counter {
            return Err(AdminCloseReason::WrongCounter);
        }
        let token = line.confirmation;
        let token_hash = token
            .as_ref()
            .map(ConfirmationToken::hash)
            .transpose()
            .map_err(|_| AdminCloseReason::MalformedLine)?;
        let signed = SignedCommand {
            operator_id: self.id,
            operator_key_fingerprint: self.key_fingerprint,
            tbs: AdminCommandTbs {
                relay,
                session_id,
                counter: line.counter,
                confirmation_token_hash: token_hash,
                command: line.command.to_owned(),
            },
            signature: line.signature,
        };
        signed
            .verify(&self.key)
            .map_err(|_| AdminCloseReason::WrongSignature)?;
        self.next_counter = self
            .next_counter
            .checked_add(1)
            .ok_or(AdminCloseReason::WrongCounter)?;

        let command = AdminCommand::parse_exact(&signed.tbs.command)
            .map_err(|_| AdminCloseReason::MalformedLine)?;
        let pending = self.pending.take();
        let verb = command.verb();
        let allowed = command
            .required_permission()
            .is_none_or(|permission| self.permissions.contains(permission));
        if !allowed {
            return Ok(AdminEvent::Refused {
                verb,
                refusal: AdminRefusal::Privileges,
            });
        }
        if let Some(token) = &token {
            let is_confirmed = pending.is_some_and(|pending| {
                pending.token.matches(token)
                    && pending.command == signed.tbs.command
                    && now < pending.expires_at
            });
            if !is_confirmed {
                return Ok(AdminEvent::Refused {
                    verb,
                    refusal: AdminRefusal::Confirmation,
                });
            }
        }
        Ok(AdminEvent::Command(Box::new(AdminCommandEvent {
            needs_confirmation: token.is_none() && command.needs_confirmation(),
            command,
            signed,
        })))
    }
}
