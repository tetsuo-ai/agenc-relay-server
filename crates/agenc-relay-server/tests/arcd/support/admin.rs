//! Signed administrative sessions over the local admin socket or admin TLS.
//! Every command is signed with the operator key, so a test can read STATS
//! batches, reload the configuration and stop a node exactly as an operator
//! would.

use std::io::{self, BufRead, BufReader, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_admin::{
    AdminChallenge, AdminCommandTbs, AdminSessionId, Challenge, ConfirmationToken,
    TransportBinding, TransportKind, decode_fixed_base64url, encode_base64url, render_admin_tag,
};

use super::{
    ClientIo, IO_TIMEOUT, NodeFixture, START_TIMEOUT, TestResult, failure, read_line, read_until,
};

const BUSY_RETRY: Duration = Duration::from_millis(50);

/// One authenticated administrative session.
pub(crate) struct AdminClient<'a> {
    reader: BufReader<Box<dyn ClientIo>>,
    fixture: &'a NodeFixture,
    session_id: AdminSessionId,
    counter: u64,
}

fn connect_socket(path: &Path) -> TestResult<UnixStream> {
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match UnixStream::connect(path) {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(error) => return Err(failure(format!("admin listener did not start: {error}"))),
        }
    }
}

/// Reads the server's `NOTE OPER CHALLENGE` for `transport`.
fn read_challenge(
    reader: &mut impl BufRead,
    transport: TransportKind,
) -> TestResult<(AdminSessionId, TransportBinding, AdminChallenge)> {
    let line = read_line(reader)?;
    let kind = match transport {
        TransportKind::Local => "local",
        TransportKind::Tls => "tls",
    };
    let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
    let [
        "NOTE",
        "OPER",
        "CHALLENGE",
        session,
        nonce,
        named,
        binding,
        ..,
    ] = fields.as_slice()
    else {
        return Err(failure(format!("unexpected admin challenge: {line}")));
    };
    if *named != kind {
        return Err(failure(format!("unexpected admin transport: {line}")));
    }
    let session_id = AdminSessionId::from_bytes(decode_fixed_base64url::<16>(session.as_bytes())?);
    let nonce = Challenge::from_bytes(decode_fixed_base64url::<32>(nonce.as_bytes())?);
    let binding = TransportBinding::from_bytes(decode_fixed_base64url::<32>(binding.as_bytes())?);
    let challenge = AdminChallenge::new(session_id, nonce, transport, binding);
    Ok((session_id, binding, challenge))
}

impl<'a> AdminClient<'a> {
    /// Opens a session on the node's local admin socket.
    pub(crate) fn connect(fixture: &'a NodeFixture) -> TestResult<Self> {
        let stream = connect_socket(&fixture.admin_socket)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        Self::authenticate(fixture, stream, TransportKind::Local, |_, _, _| Ok(()))
    }

    /// Reads the challenge on an open transport, passes the transport and the
    /// challenge's session ID and binding to `check`, and answers it with the
    /// operator's signature.
    pub(crate) fn authenticate<S: ClientIo + 'static>(
        fixture: &'a NodeFixture,
        stream: S,
        transport: TransportKind,
        check: impl FnOnce(&S, &AdminSessionId, &TransportBinding) -> TestResult,
    ) -> TestResult<Self> {
        let mut reader = BufReader::new(stream);
        let (session_id, binding, challenge) = read_challenge(&mut reader, transport)?;
        check(reader.get_ref(), &session_id, &binding)?;
        // PING needs no operator.
        reader.get_mut().write_all(b"PING bootstrap\r\n")?;
        reader.get_mut().flush()?;
        assert_eq!(read_line(&mut reader)?, "PONG :bootstrap");
        let proof =
            challenge.sign_oper(fixture.network_id, fixture.server_id, &fixture.operator_key)?;
        let oper = format!(
            "OPER {} {}\r\n",
            fixture.operator_id.to_base64url(),
            encode_base64url(proof.as_bytes())
        );
        reader.get_mut().write_all(oper.as_bytes())?;
        reader.get_mut().flush()?;
        // The server speaks next only in answer to OPER's first command, so
        // the reader holds nothing.
        let stream: Box<dyn ClientIo> = Box::new(reader.into_inner());
        Ok(Self {
            reader: BufReader::new(stream),
            fixture,
            session_id,
            counter: 0,
        })
    }

    /// Signs and sends one command without waiting for its reply.
    pub(crate) fn send(&mut self, command: &str) -> TestResult {
        self.send_confirmed(command, None)
    }

    fn send_confirmed(
        &mut self,
        command: &str,
        confirmation: Option<&ConfirmationToken>,
    ) -> TestResult {
        let tbs = AdminCommandTbs::new(
            self.fixture.network_id,
            self.fixture.server_id,
            self.session_id,
            self.counter,
            confirmation.map(ConfirmationToken::hash).transpose()?,
            command.as_bytes(),
        )?;
        let signature = tbs.sign(&self.fixture.operator_key)?;
        let tag = render_admin_tag(self.counter, &signature, confirmation);
        self.reader
            .get_mut()
            .write_all(format!("{tag} {command}\r\n").as_bytes())?;
        self.reader.get_mut().flush()?;
        self.counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| failure("admin command counter overflow"))?;
        Ok(())
    }

    pub(crate) fn read_line(&mut self) -> TestResult<String> {
        read_line(&mut self.reader)
    }

    /// Sends one command and returns the first line of its reply.
    pub(crate) fn command_line(&mut self, command: &str) -> TestResult<String> {
        self.send(command)?;
        self.read_line()
    }

    /// Sends one command and returns every line through the first that
    /// contains `ending`.
    pub(crate) fn command_until(&mut self, command: &str, ending: &str) -> TestResult<Vec<String>> {
        self.send(command)?;
        read_until(&mut self.reader, |line| line.contains(ending))
    }

    /// Sends one command and returns every line through the batch end.
    ///
    /// A refused command answers one FAIL line and no batch. `FAIL <verb>
    /// BUSY` is the daemon's transient refusal, which it gives while its
    /// audit commit cannot be admitted; the command is repeated until it is
    /// served or the deadline passes.
    pub(crate) fn command_batch(&mut self, command: &str) -> TestResult<Vec<String>> {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            self.send(command)?;
            let mut in_batch = false;
            let lines = read_until(&mut self.reader, |line| {
                in_batch |= line.starts_with("BATCH +");
                line.starts_with("BATCH -") || (!in_batch && line.starts_with("FAIL "))
            })?;
            let busy = lines.last().is_some_and(|line| {
                let mut words = line.split_ascii_whitespace();
                words.next() == Some("FAIL") && words.nth(1) == Some("BUSY")
            });
            if !busy || Instant::now() >= deadline {
                return Ok(lines);
            }
            thread::sleep(BUSY_RETRY);
        }
    }

    /// Reads one STATS selector into ordered field and value pairs.
    pub(crate) fn stats(&mut self, selector: &str) -> TestResult<Vec<(String, u64)>> {
        let lines = self.command_batch(&format!("STATS {selector}"))?;
        stats_values(selector, &lines)
    }

    /// Sends a confirmation-gated command and returns the token it is offered.
    pub(crate) fn request_confirmation(&mut self, command: &str) -> TestResult<ConfirmationToken> {
        let offer = self.command_line(command)?;
        let verb = command.split_ascii_whitespace().next().unwrap_or_default();
        let token = offer
            .strip_prefix(&format!("NOTE {verb} CONFIRM "))
            .and_then(|rest| rest.split_ascii_whitespace().next())
            .ok_or_else(|| failure(format!("{verb} was not offered for confirmation: {offer}")))?;
        Ok(ConfirmationToken::parse(token.as_bytes())?)
    }

    /// Confirms `command` with its token and returns the reply line.
    pub(crate) fn confirm(
        &mut self,
        command: &str,
        token: &ConfirmationToken,
    ) -> TestResult<String> {
        self.send_confirmed(command, Some(token))?;
        self.read_line()
    }

    /// Runs a confirmation-gated command that ends the process.
    pub(crate) fn confirm_process(&mut self, command: &str) -> TestResult {
        let token = self.request_confirmation(command)?;
        self.send_confirmed(command, Some(&token))?;
        // A committed process action closes the transport; a refusal answers.
        let mut line = String::new();
        match self.reader.read_line(&mut line) {
            Ok(_) if line.starts_with("FAIL") => Err(failure(line.trim_end().to_owned())),
            Ok(_) => Ok(()),
            Err(error) if closed(&error) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn quit(mut self) -> TestResult {
        self.send("QUIT")?;
        let mut byte = [0_u8; 1];
        match self.reader.read(&mut byte) {
            Ok(0) => Ok(()),
            Ok(_) => Err(failure("admin QUIT returned unexpected output")),
            Err(error) if closed(&error) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}

fn closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
    )
}

/// The field and value pairs of an already collected STATS batch.
pub(crate) fn stats_values(selector: &str, lines: &[String]) -> TestResult<Vec<(String, u64)>> {
    let mut values = Vec::new();
    for line in lines {
        let Some((head, _)) = line.split_once(" :") else {
            continue;
        };
        let mut fields = head.rsplit(' ');
        let (Some(value), Some(name)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(value) = value.parse::<u64>() else {
            continue;
        };
        if name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
        {
            values.push((name.to_owned(), value));
        }
    }
    if values.is_empty() {
        return Err(failure(format!(
            "STATS {selector} returned no fields: {lines:?}"
        )));
    }
    Ok(values)
}
