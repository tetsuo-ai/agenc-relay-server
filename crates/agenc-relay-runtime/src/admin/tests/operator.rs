//! An operator and the connection that carries the lines.
#![forbid(unsafe_code)]

use agenc_relay_admin::{
    AdminClient, AdminReply, AdminTransport, ConfirmationToken, RelayIdentity,
};
use agenc_relay_crypto::SigningKey;
use tokio::io::{
    AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader, DuplexStream,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::super::connection::{AdminMessage, AdminOutput};
use super::running::Running;
use super::support::{Person, soon};
use crate::connection::{ConnectionExit, ConnectionGeneration};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::CloseReason;
use crate::test_support::TestResult;

/// What a refusal says after its verb.
pub(super) const PRIVILEGES: &str = "PRIVILEGES :You may not do this";
pub(super) const CONFIRMATION: &str = "CONFIRMATION :The confirmation is wrong or too old";
pub(super) const BUSY: &str = "BUSY :The relay is busy, try again";
pub(super) const INVALID_TARGET: &str =
    "INVALID_TARGET :The target does not exist or does not allow this";
pub(super) const UNAVAILABLE: &str = "UNAVAILABLE :This relay is not set up for the command";
pub(super) const AUDIT_KEY_EXPIRED: &str =
    "AUDIT_KEY_EXPIRED :The audit key does not count now, so nothing can be recorded";
pub(super) const BACKUP_KEY_EXPIRED: &str =
    "BACKUP_KEY_EXPIRED :The backup key does not count now, so the backup could not be restored";
pub(super) const NO_CLOCK: &str = "NO_CLOCK :The clock of the machine is wrong";
pub(super) const STORAGE_UNAVAILABLE: &str = "STORAGE_UNAVAILABLE :The database is not available";
pub(super) const RESTART_REQUIRED: &str = "RESTART_REQUIRED :The new configuration needs a restart";
pub(super) const INVALID_CONFIG: &str = "INVALID_CONFIG :The new configuration has errors";
pub(super) const TOO_LARGE: &str =
    "TOO_LARGE :The answer would be too long, ask for a smaller part";

/// The answer to a command that is not carried out.
pub(super) fn refused(command: &str, reason: &str) -> [String; 1] {
    [format!("FAIL {} {reason}", verb(command))]
}

/// The answer to a command that is refused and says more about it than the reason.
pub(super) fn explained(command: &str, details: &[&str], reason: &str) -> Vec<String> {
    let verb = verb(command);
    let details = details
        .iter()
        .map(|text| format!("NOTE {verb} TEXT :{text}"));
    details.chain(refused(command, reason)).collect()
}

/// The answer to a command that is done and needs no other words than these.
pub(super) fn done(command: &str, text: &str) -> [String; 1] {
    [format!("NOTE {} OK :{text}", verb(command))]
}

fn verb(command: &str) -> &str {
    command.split(' ').next().unwrap_or_default()
}

/// The operator's end of a connection, line by line.
pub(super) struct Wire {
    pub(super) stream: BufReader<DuplexStream>,
    pub(super) task: JoinHandle<ConnectionExit>,
}

impl Wire {
    /// The next line with its end. It is empty when there is none.
    pub(super) async fn line(&mut self) -> TestResult<String> {
        let mut line = String::new();
        soon(self.stream.read_line(&mut line)).await??;
        Ok(line)
    }

    pub(super) async fn send(&mut self, line: &str) -> TestResult {
        Ok(soon(self.stream.write_all(line.as_bytes())).await??)
    }

    /// What the relay still says, and why the connection ends.
    pub(super) async fn end(mut self) -> TestResult<(String, CloseReason)> {
        let mut rest = String::new();
        soon(self.stream.read_to_string(&mut rest)).await??;
        Ok((rest, soon(self.task).await??.reason))
    }
}

/// An operator who is logged in.
pub(super) struct Operator<'a> {
    client: AdminClient<'a>,
    pub(super) wire: Wire,
    /// What the relay wants to see with the last command once more.
    token: Option<ConfirmationToken>,
}

impl<'a> Operator<'a> {
    pub(super) async fn log_in(
        mut wire: Wire,
        relay: RelayIdentity,
        key: &'a SigningKey,
    ) -> TestResult<Self> {
        let challenge = wire.line().await?;
        let transport = AdminTransport::Local;
        let (client, line) = AdminClient::log_in(challenge.as_bytes(), relay, transport, key)?;
        wire.send(&line).await?;
        let mut operator = Self {
            client,
            wire,
            token: None,
        };
        let answer = operator.answer().await?;
        if answer != ["NOTE OPER OK :You are logged in"] {
            return Err(format!("no login: {answer:?}").into());
        }
        Ok(operator)
    }

    /// Gives a command and returns the lines of the answer without their ends.
    pub(super) async fn ask(&mut self, command: &str) -> TestResult<Vec<String>> {
        self.give(command).await?;
        self.answer().await
    }

    /// Gives a command and does not wait for the answer.
    pub(super) async fn give(&mut self, command: &str) -> TestResult {
        let line = self.sign(command)?;
        self.wire.send(&line).await
    }

    /// The line that gives a command.
    pub(super) fn sign(&mut self, command: &str) -> TestResult<String> {
        Ok(self.client.command(command)?)
    }

    /// Gives a command and confirms it if the relay asks back.
    pub(super) async fn insist(&mut self, command: &str) -> TestResult<Vec<String>> {
        let answer = self.ask(command).await?;
        if self.token.is_some() {
            return self.confirm().await;
        }
        Ok(answer)
    }

    /// Repeats the last command as the relay wants it.
    pub(super) async fn confirm(&mut self) -> TestResult<Vec<String>> {
        let token = self.token.take().ok_or("nothing to confirm")?;
        let line = self.client.confirm(token)?;
        self.wire.send(&line).await?;
        self.answer().await
    }

    /// Whether the relay waits for the last command once more.
    pub(super) const fn has_to_confirm(&self) -> bool {
        self.token.is_some()
    }

    /// Reads an answer to its end.
    pub(super) async fn answer(&mut self) -> TestResult<Vec<String>> {
        self.token = None;
        let mut lines = Vec::new();
        loop {
            let line = self.wire.line().await?;
            let reply = self.client.receive(line.as_bytes())?;
            lines.push(line.trim_end().to_owned());
            let is_last = reply.ends_answer();
            if let AdminReply::Confirm(token) = reply {
                self.token = Some(token);
            }
            if is_last {
                return Ok(lines);
            }
        }
    }
}

/// An operator who is logged in over a connection that the test plays. So the test decides what
/// the owner finds in its inbox at the same time.
pub(super) struct Played<'a> {
    client: AdminClient<'a>,
    running: &'a Running,
    answers: mpsc::Receiver<AdminOutput>,
}

impl<'a> Played<'a> {
    /// No other connection has so high a number.
    const GENERATION: ConnectionGeneration = ConnectionGeneration::new(1_000);

    pub(super) async fn log_in(running: &'a Running, person: &'a Person) -> TestResult<Self> {
        let (output, mut answers) = mpsc::channel(2);
        let opened = AdminMessage::Opened {
            peer: person.peer(),
            purpose: ListenerPurpose::AdminLocal,
            output,
        };
        tell(running, opened).await?;
        let challenge = soon(answers.recv()).await?.ok_or("no challenge")?;
        let (client, login) = AdminClient::log_in(
            challenge.lines.concat().as_bytes(),
            running.identity,
            AdminTransport::Local,
            &person.key,
        )?;
        tell(running, AdminMessage::Line(login.into_bytes())).await?;
        let mut played = Self {
            client,
            running,
            answers,
        };
        let welcome = played.output().await?.ok_or("no login")?;
        played.client.receive(welcome.lines.concat().as_bytes())?;
        Ok(played)
    }

    /// Tells the owner something that a connection can tell.
    pub(super) async fn tell(&self, message: AdminMessage) -> TestResult {
        tell(self.running, message).await
    }

    /// Gives a command and does not wait for the answer.
    pub(super) async fn give(&mut self, command: &str) -> TestResult {
        let line = self.client.command(command)?;
        self.tell(AdminMessage::Line(line.into_bytes())).await
    }

    /// What the owner sends next. There is nothing when it has let go of the connection.
    pub(super) async fn output(&mut self) -> TestResult<Option<AdminOutput>> {
        soon(self.answers.recv()).await
    }
}

async fn tell(running: &Running, message: AdminMessage) -> TestResult {
    let is_told = running.port.tell(Played::GENERATION, message).await;
    is_told.map_err(|_| "no owner".into())
}
