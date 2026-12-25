//! One connection to a relay: the login, then a command and its answer.

use std::{fmt, io};

use agenc_relay_admin::{
    AdminClient, AdminError, AdminReply, AdminTransport, ConfirmationToken,
    MAX_ADMIN_OUTPUT_LINE_BYTES, RelayIdentity,
};
use agenc_relay_crypto::SigningKey;
use agenc_relay_transport::CLOSE_NOTIFY_GRACE;
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
};
use tokio::time::timeout;

use crate::failure::{Failure, INCOMPLETE};

/// Bytes in both directions.
pub(super) trait Stream: AsyncRead + AsyncWrite + Unpin {}

impl<T: AsyncRead + AsyncWrite + Unpin> Stream for T {}

/// The person or the script that gives the command.
pub(super) trait Console {
    /// Takes one line of the answer.
    fn show(&mut self, reply: &AdminReply) -> Result<(), Failure>;

    /// Agrees to a dangerous command, or fails.
    fn confirm(&mut self, command: &str) -> Result<(), Failure>;
}

/// A connection on which the operator is logged in.
pub(super) struct Session<'a, S> {
    stream: BufReader<S>,
    client: AdminClient<'a>,
}

impl<'a, S: Stream> Session<'a, S> {
    pub(super) async fn log_in(
        stream: S,
        relay: RelayIdentity,
        transport: AdminTransport,
        key: &'a SigningKey,
    ) -> Result<Self, Failure> {
        let mut stream = BufReader::new(stream);
        let challenge = read_line(&mut stream)
            .await
            .map_err(|error| Broken::Connection(error).before_command())?;
        let (client, line) = AdminClient::log_in(&challenge, relay, transport, key)
            .map_err(|error| Broken::Protocol(error).before_command())?;
        let mut session = Self { stream, client };
        session.send(&line).await.map_err(Broken::before_command)?;
        match session.receive().await.map_err(Broken::before_command)? {
            AdminReply::Done(_) => Ok(session),
            _ => Err(Failure::new(
                "the relay refused the login; it needs an enabled [[moderation.operator]] with \
                 the fingerprint of this key who may connect in this way (local_uids or \
                 tls_spki_sha256), and its network ID and server ID have to be the given ones",
            )),
        }
    }

    /// Gives a command and shows the answer. It succeeds only if the relay did what it says.
    pub(super) async fn run(
        &mut self,
        command: &str,
        console: &mut impl Console,
    ) -> Result<(), Failure> {
        let line = self.client.command(command);
        let token = self.ask(line, console).await?;
        if let Some(token) = token {
            console.confirm(command)?;
            let line = self.client.confirm(token);
            // The client accepts no second question.
            self.ask(line, console).await?;
        }
        Ok(())
    }

    /// Sends a command and shows the answer to its end. With a token the relay has done nothing
    /// yet and wants the command again.
    async fn ask(
        &mut self,
        line: Result<String, AdminError>,
        console: &mut impl Console,
    ) -> Result<Option<ConfirmationToken>, Failure> {
        let line =
            line.map_err(|error| Failure::new(format!("the command cannot be sent: {error}")))?;
        self.send(&line).await.map_err(Broken::after_command)?;
        let mut has_lines = false;
        loop {
            match self.receive().await.map_err(Broken::after_command)? {
                AdminReply::Confirm(token) => return Ok(Some(token)),
                AdminReply::Refused(refusal) => {
                    return Err(Failure::new(format!(
                        "the relay did not do it: {} ({})",
                        refusal.text(),
                        refusal.code()
                    )));
                }
                reply @ AdminReply::Done(_) => {
                    // After other lines it says only that these were all.
                    if !has_lines {
                        console.show(&reply)?;
                    }
                    return Ok(None);
                }
                reply => {
                    console.show(&reply)?;
                    has_lines = true;
                }
            }
        }
    }

    /// Ends the connection. The command is over, so it does not matter whether this works.
    pub(super) async fn close(mut self) {
        let _ = timeout(CLOSE_NOTIFY_GRACE, self.stream.shutdown()).await;
    }

    async fn send(&mut self, line: &str) -> Result<(), Broken> {
        let written = async {
            self.stream.write_all(line.as_bytes()).await?;
            self.stream.flush().await
        };
        written.await.map_err(Broken::Connection)
    }

    async fn receive(&mut self) -> Result<AdminReply, Broken> {
        let line = read_line(&mut self.stream)
            .await
            .map_err(Broken::Connection)?;
        match self.client.receive(&line).map_err(Broken::Protocol)? {
            AdminReply::Closing(text) => Err(Broken::Closed(text)),
            reply => Ok(reply),
        }
    }
}

/// Reads a line with its end.
async fn read_line(stream: &mut BufReader<impl Stream>) -> io::Result<Vec<u8>> {
    let maximum = u64::try_from(MAX_ADMIN_OUTPUT_LINE_BYTES).unwrap_or(u64::MAX);
    let mut line = Vec::new();
    stream.take(maximum).read_until(b'\n', &mut line).await?;
    if line.is_empty() {
        let closed = "the relay closed it";
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, closed));
    }
    Ok(line)
}

/// Why the session cannot go on.
enum Broken {
    Connection(io::Error),
    /// The relay has said why it ends the session.
    Closed(String),
    /// The other end does not speak like a relay.
    Protocol(AdminError),
}

impl Broken {
    /// The relay has not got a command yet.
    fn before_command(self) -> Failure {
        let advice = match self {
            Self::Connection(_) => {
                "; the listener of the relay may not know this user (allowed_uids) or this TLS \
                 key (tls_spki_sha256 of an operator)"
            }
            Self::Closed(_) | Self::Protocol(_) => "",
        };
        Failure::new(format!("{self}{advice}"))
    }

    /// The relay may have got a command.
    fn after_command(self) -> Failure {
        let advice = "the relay may have carried out the command, and its audit log tells";
        Failure::with_code(INCOMPLETE, format!("{self}; {advice}"))
    }
}

impl fmt::Display for Broken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connection(error) => write!(formatter, "the connection ended: {error}"),
            Self::Closed(text) => write!(formatter, "the relay closed the connection: {text}"),
            Self::Protocol(error) => {
                write!(
                    formatter,
                    "the other end is no relay of this version: {error}"
                )
            }
        }
    }
}

#[cfg(test)]
mod tests;
