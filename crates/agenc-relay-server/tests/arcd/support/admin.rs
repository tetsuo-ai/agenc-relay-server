//! The operator of a node: logs in with the operator's key and gives commands, on the machine of
//! the node or over TLS.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_admin::{
    AdminClient as Session, AdminRefusal, AdminReply, AdminTransport, ConfirmationToken,
    RelayIdentity,
};

use super::{ClientIo, IO_TIMEOUT, NodeFixture, START_TIMEOUT, TestResult, failure};

const BUSY_RETRY: Duration = Duration::from_millis(50);

/// A connection on which the operator is logged in.
pub(crate) struct AdminClient<'a> {
    stream: BufReader<Box<dyn ClientIo>>,
    session: Session<'a>,
}

impl<'a> AdminClient<'a> {
    /// Logs in on the admin socket of the node, as soon as that is there.
    pub(crate) fn connect(fixture: &'a NodeFixture) -> TestResult<Self> {
        let stream = connect_socket(&fixture.admin_socket)?;
        stream.set_read_timeout(Some(IO_TIMEOUT))?;
        stream.set_write_timeout(Some(IO_TIMEOUT))?;
        Self::log_in(fixture, stream, AdminTransport::Local)
    }

    /// Logs in on an open connection.
    pub(crate) fn log_in(
        fixture: &'a NodeFixture,
        stream: impl ClientIo + 'static,
        transport: AdminTransport,
    ) -> TestResult<Self> {
        let mut stream: BufReader<Box<dyn ClientIo>> = BufReader::new(Box::new(stream));
        let relay = RelayIdentity {
            network_id: fixture.network_id,
            server_id: fixture.server_id,
        };
        let challenge = read_answer_line(&mut stream)?;
        let (session, line) = Session::log_in(
            challenge.as_bytes(),
            relay,
            transport,
            &fixture.operator_key,
        )?;
        let mut client = Self { stream, session };
        client.send(&line)?;
        match client.receive()? {
            (_, AdminReply::Done(_)) => Ok(client),
            (line, _) => Err(failure(format!("the operator is not logged in: {line}"))),
        }
    }

    /// Gives a command and returns every line of the answer as it came. The last one tells what
    /// became of the command.
    pub(crate) fn command(&mut self, command: &str) -> TestResult<Vec<String>> {
        let line = self.session.command(command)?;
        Ok(lines(self.ask(&line)?))
    }

    /// Gives a command that has to succeed, and returns the answer. Confirms the command if the
    /// relay wants that, and tries again while the relay is busy.
    pub(crate) fn run(&mut self, command: &str) -> TestResult<Vec<AdminReply>> {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            let line = self.session.command(command)?;
            let mut answer = self.ask(&line)?;
            if let Some((_, AdminReply::Confirm(token))) =
                answer.pop_if(|(_, reply)| matches!(reply, AdminReply::Confirm(_)))
            {
                let line = self.session.confirm(token)?;
                answer = self.ask(&line)?;
            }
            match answer.last() {
                Some((_, AdminReply::Done(_))) => {
                    return Ok(answer.into_iter().map(|(_, reply)| reply).collect());
                }
                Some((_, AdminReply::Refused(AdminRefusal::Busy))) if Instant::now() < deadline => {
                    thread::sleep(BUSY_RETRY);
                }
                _ => {
                    let answer = lines(answer);
                    return Err(failure(format!("{command} did not succeed: {answer:?}")));
                }
            }
        }
    }

    /// The figures of `STATS <selector>`.
    pub(crate) fn stats(&mut self, selector: &str) -> TestResult<Vec<(String, u64)>> {
        let figures = self
            .run(&format!("STATS {selector}"))?
            .into_iter()
            .filter_map(|reply| match reply {
                AdminReply::Value { name, value } => Some((name, value)),
                _ => None,
            })
            .collect::<Vec<_>>();
        if figures.is_empty() {
            return Err(failure(format!("STATS {selector} has no figures")));
        }
        Ok(figures)
    }

    /// Whether somebody with this nickname has a session.
    pub(crate) fn finds(&mut self, nickname: &str) -> TestResult<bool> {
        let answer = self.command(&format!("SHOW USER {nickname}"))?;
        Ok(answer.iter().any(|line| line.contains(" FIELD user ")))
    }

    /// Gives a dangerous command and does not confirm it. Nothing has happened then.
    pub(crate) fn request_confirmation(&mut self, command: &str) -> TestResult<ConfirmationToken> {
        let line = self.session.command(command)?;
        match self.ask(&line)?.pop() {
            Some((_, AdminReply::Confirm(token))) => Ok(token),
            _ => Err(failure(format!("{command} needs no confirmation"))),
        }
    }

    /// Repeats the command that got `token`, and returns the lines of the answer.
    pub(crate) fn confirm(&mut self, token: ConfirmationToken) -> TestResult<Vec<String>> {
        let line = self.session.confirm(token)?;
        Ok(lines(self.ask(&line)?))
    }

    /// Sends a line and reads the whole answer.
    fn ask(&mut self, line: &str) -> TestResult<Vec<(String, AdminReply)>> {
        self.send(line)?;
        let mut answer = Vec::new();
        loop {
            let (line, reply) = self.receive()?;
            let is_last = reply.ends_answer();
            answer.push((line, reply));
            if is_last {
                return Ok(answer);
            }
        }
    }

    fn send(&mut self, line: &str) -> TestResult {
        self.stream.get_mut().write_all(line.as_bytes())?;
        self.stream.get_mut().flush()?;
        Ok(())
    }

    /// Reads a line and what it means.
    fn receive(&mut self) -> TestResult<(String, AdminReply)> {
        let line = read_answer_line(&mut self.stream)?;
        let reply = self.session.receive(line.as_bytes())?;
        Ok((line.trim_end().to_owned(), reply))
    }
}

fn lines(answer: Vec<(String, AdminReply)>) -> Vec<String> {
    answer.into_iter().map(|(line, _)| line).collect()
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

/// Reads a line with its end.
fn read_answer_line(stream: &mut BufReader<Box<dyn ClientIo>>) -> TestResult<String> {
    let mut line = String::new();
    if stream.read_line(&mut line)? == 0 {
        return Err(failure("the relay closed the administration"));
    }
    Ok(line)
}
