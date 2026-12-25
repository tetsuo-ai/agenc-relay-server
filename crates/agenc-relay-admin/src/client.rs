//! The operator's half of a session.

use agenc_relay_crypto::SigningKey;

use crate::line::AdminLine;
use crate::login::Login;
use crate::{
    AdminCommand, AdminCommandTbs, AdminError, AdminReply, AdminSessionId, AdminTransport,
    ConfirmationToken, LOGIN_VERB, RelayIdentity,
};

/// One administration connection as the operator sees it.
///
/// It turns what the operator types into signed lines and reads the answers. The caller owns the
/// connection: it sends every line that a method returns, and hands over every line that arrives.
/// One command is open at a time, from its line to the reply that ends the answer.
pub struct AdminClient<'a> {
    key: &'a SigningKey,
    relay: RelayIdentity,
    session_id: AdminSessionId,
    next_counter: u64,
    state: State,
}

enum State {
    /// The login waits for its answer.
    LoggingIn,
    /// The next command can be sent. If the relay wants the last one repeated, it is kept here.
    Ready(Option<AdminCommand>),
    /// A command waits for the end of its answer.
    Waiting {
        command: AdminCommand,
        confirmed: bool,
    },
    /// The session is over.
    Closed,
}

impl<'a> AdminClient<'a> {
    /// Answers the first line of a relay. The result is the client and the login line to send.
    ///
    /// `relay` is the relay that the operator means to administer, and `transport` the connection
    /// as this end sees it. If the relay disagrees on either, it refuses the login.
    pub fn log_in(
        challenge: &[u8],
        relay: RelayIdentity,
        transport: AdminTransport,
        key: &'a SigningKey,
    ) -> Result<(Self, String), AdminError> {
        let session_id = AdminSessionId::parse_challenge(challenge)?;
        let line = Login::sign(relay, session_id, transport, key)?.render();
        let client = Self {
            key,
            relay,
            session_id,
            next_counter: 0,
            state: State::LoggingIn,
        };
        Ok((client, line))
    }

    /// Reads what the operator typed and signs it. The result is the line to send.
    ///
    /// The errors [`AdminError::Command`] and [`AdminError::Argument`] are about the typed text
    /// and change nothing. While an answer is open the result is [`AdminError::State`].
    pub fn command(&mut self, text: &str) -> Result<String, AdminError> {
        if !matches!(self.state, State::Ready(_)) {
            return Err(AdminError::State);
        }
        self.send(AdminCommand::parse(text)?, None)
    }

    /// Repeats the last command with the token of [`AdminReply::Confirm`], after the operator has
    /// agreed. The result is the line to send.
    ///
    /// An operator who does not agree just gives the next command.
    pub fn confirm(&mut self, token: ConfirmationToken) -> Result<String, AdminError> {
        let State::Ready(unconfirmed) = &mut self.state else {
            return Err(AdminError::State);
        };
        let command = unconfirmed.take().ok_or(AdminError::State)?;
        self.send(command, Some(token))
    }

    /// Reads one line of the relay, complete with its CRLF.
    ///
    /// The answer is complete when [`AdminReply::ends_answer`] says so. A refused login and
    /// [`AdminReply::Closing`] end the session. So does a line that makes no sense here, because
    /// nothing after it can be trusted.
    pub fn receive(&mut self, line: &[u8]) -> Result<AdminReply, AdminError> {
        let state = std::mem::replace(&mut self.state, State::Closed);
        let verb = match &state {
            State::LoggingIn => Some(LOGIN_VERB),
            State::Ready(_) => None,
            State::Waiting { command, .. } => Some(command.verb()),
            State::Closed => return Err(AdminError::State),
        };
        let reply = AdminReply::parse(line, verb)?;
        self.state = match (&reply, state) {
            (AdminReply::Closing(_), _) | (AdminReply::Refused(_), State::LoggingIn) => {
                State::Closed
            }
            (AdminReply::Done(_) | AdminReply::Refused(_), _) => State::Ready(None),
            (
                AdminReply::Confirm(_),
                State::Waiting {
                    command,
                    confirmed: false,
                },
            ) => State::Ready(Some(command)),
            // Nothing is left to confirm.
            (AdminReply::Confirm(_), _) => return Err(AdminError::Line),
            (_, state) => state,
        };
        Ok(reply)
    }

    fn send(
        &mut self,
        command: AdminCommand,
        confirmation: Option<ConfirmationToken>,
    ) -> Result<String, AdminError> {
        let confirmed = confirmation.is_some();
        let tbs = AdminCommandTbs {
            relay: self.relay,
            session_id: self.session_id,
            counter: self.next_counter,
            confirmation_token_hash: confirmation
                .as_ref()
                .map(ConfirmationToken::hash)
                .transpose()?,
            command: command.to_text(),
        };
        let line = AdminLine {
            counter: tbs.counter,
            signature: tbs.sign(self.key)?,
            confirmation,
            command: &tbs.command,
        }
        .render();
        self.next_counter = self.next_counter.checked_add(1).ok_or(AdminError::State)?;
        self.state = State::Waiting { command, confirmed };
        Ok(line)
    }
}
