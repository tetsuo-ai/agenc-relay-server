//! A chat client over TLS or WebSocket.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::websocket::WebSocketClient;
use super::{
    IO_TIMEOUT, NodeFixture, START_TIMEOUT, TRANSCRIPT_LINES, TestResult, assert_contains, failure,
    read_account_state,
};

pub(crate) type TlsClient = StreamOwned<ClientConnection, TcpStream>;

/// How long one reply may take when other traffic is interleaved before it.
const REPLY_DEADLINE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(crate) enum ClientTransport {
    Tcp,
    TextWebSocket,
    BinaryWebSocket,
}

pub(crate) trait ClientIo: Read + Write + Send {}
impl<T: Read + Write + Send> ClientIo for T {}

/// Connects to a listener, waiting until the daemon behind it has started.
pub(crate) fn connect_tcp(address: SocketAddr) -> TestResult<TcpStream> {
    let deadline = Instant::now() + START_TIMEOUT;
    let socket = loop {
        match TcpStream::connect(address) {
            Ok(socket) => break socket,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Err(error) => return Err(failure(format!("listener did not start: {error}"))),
        }
    };
    socket.set_read_timeout(Some(IO_TIMEOUT))?;
    socket.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(socket)
}

/// Completes a TLS handshake with the listener at `address`.
pub(crate) fn connect_tls(
    address: SocketAddr,
    dns_name: &str,
    config: Arc<ClientConfig>,
) -> TestResult<TlsClient> {
    let socket = connect_tcp(address)?;
    let connection = ClientConnection::new(config, ServerName::try_from(dns_name.to_owned())?)?;
    let mut stream = StreamOwned::new(connection, socket);
    while stream.conn.is_handshaking() {
        stream.conn.complete_io(&mut stream.sock)?;
    }
    Ok(stream)
}

/// Connects to a WebSocket listener with the HTTP/1.1 ALPN, before the
/// upgrade request.
pub(crate) fn connect_https(fixture: &NodeFixture) -> TestResult<TlsClient> {
    let mut config = (*fixture.client_config()?).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    connect_tls(fixture.public_address, &fixture.dns_name, Arc::new(config))
}

pub(crate) struct ArcClient {
    pub(crate) reader: BufReader<Box<dyn ClientIo>>,
    /// SASL completed on this connection, so its welcome burst ends with the
    /// authenticated account state.
    pub(crate) logged_in: bool,
    /// The nickname the connection registered under; a login after
    /// registration follows its `903` with `900`.
    pub(crate) registered: Option<String>,
    /// The last `900` the connection read.
    pub(crate) account_state: Option<String>,
}

/// The outcome of one registration attempt.
pub(crate) enum Registration {
    Welcome(Vec<String>),
    Unavailable(Vec<String>),
}

impl ArcClient {
    pub(crate) fn connect(fixture: &NodeFixture) -> TestResult<Self> {
        Self::connect_transport(fixture, ClientTransport::Tcp)
    }

    pub(crate) fn connect_transport(
        fixture: &NodeFixture,
        transport: ClientTransport,
    ) -> TestResult<Self> {
        let stream: Box<dyn ClientIo> = match transport {
            ClientTransport::Tcp => Box::new(connect_tls(
                fixture.public_address,
                &fixture.dns_name,
                fixture.client_config()?,
            )?),
            ClientTransport::TextWebSocket | ClientTransport::BinaryWebSocket => Box::new(
                WebSocketClient::upgrade(connect_https(fixture)?, &fixture.dns_name, transport)?,
            ),
        };
        Ok(Self::over(stream))
    }

    /// A client on an open transport.
    pub(crate) fn over(stream: Box<dyn ClientIo>) -> Self {
        Self {
            reader: BufReader::new(stream),
            logged_in: false,
            registered: None,
            account_state: None,
        }
    }

    pub(crate) fn send(&mut self, command: &str) -> TestResult {
        self.reader.get_mut().write_all(command.as_bytes())?;
        self.reader.get_mut().write_all(b"\r\n")?;
        self.reader.get_mut().flush()?;
        Ok(())
    }

    /// Reads one line; `expected` names it in the error.
    pub(crate) fn read_reply(&mut self, expected: &str) -> TestResult<String> {
        read_line(&mut self.reader).map_err(|error| failure(format!("{expected}: {error}")))
    }

    /// Reads until `complete` accepts a line. The transcript bound and the
    /// deadline keep a predicate that never matches from reading forever;
    /// a server PING on the way is answered.
    pub(crate) fn read_until(
        &mut self,
        mut complete: impl FnMut(&str) -> bool,
    ) -> TestResult<Vec<String>> {
        let deadline = Instant::now() + REPLY_DEADLINE;
        let mut lines = Vec::new();
        for _ in 0..TRANSCRIPT_LINES {
            if Instant::now() > deadline {
                return Err(failure(format!(
                    "reply did not arrive within {REPLY_DEADLINE:?}; received {lines:?}"
                )));
            }
            let line = read_line(&mut self.reader).map_err(|error| {
                failure(format!(
                    "reply ended before its terminator ({error}); received {lines:?}"
                ))
            })?;
            let command = line
                .strip_prefix(':')
                .and_then(|prefixed| prefixed.split_once(' '))
                .map_or(line.as_str(), |(_, command)| command);
            if let Some(token) = command.strip_prefix("PING :") {
                self.send(&format!("PONG :{token}"))?;
            }
            let done = complete(&line);
            lines.push(line);
            if done {
                return Ok(lines);
            }
        }
        Err(failure(format!(
            "reply exceeded the {TRANSCRIPT_LINES}-line bound: {lines:?}"
        )))
    }

    pub(crate) fn send_until(&mut self, command: &str, ending: &str) -> TestResult<Vec<String>> {
        self.send(command)?;
        self.read_until(|line| line.contains(ending))
    }

    /// Reads lines until `complete` matches or the server closes the
    /// transport, returning whatever arrived; failure paths may end either
    /// way.
    pub(crate) fn read_leniently(&mut self, mut complete: impl FnMut(&str) -> bool) -> Vec<String> {
        let mut lines = Vec::new();
        for _ in 0..TRANSCRIPT_LINES {
            let Ok(line) = read_line(&mut self.reader) else {
                break;
            };
            let done = complete(&line);
            lines.push(line);
            if done {
                break;
            }
        }
        lines
    }

    /// Sends every line, then a PING, and collects the replies up to the
    /// PONG or the transport close.
    pub(crate) fn send_and_sync(&mut self, lines: &[impl AsRef<str>]) -> TestResult<Vec<String>> {
        for line in lines {
            self.send(line.as_ref())?;
        }
        self.send("PING :sync")?;
        let mut replies = self.read_leniently(|line| line.ends_with("PONG :sync"));
        replies.retain(|line| !line.ends_with("PONG :sync"));
        Ok(replies)
    }

    /// Reads the complete `CAP LS 302` advertisement.
    pub(crate) fn capabilities(&mut self) -> TestResult<Vec<String>> {
        self.send("CAP LS 302")?;
        self.read_until(|line| line.contains(" CAP * LS ") && !line.contains(" CAP * LS * :"))
    }

    /// Requests `capabilities` and requires each in the acknowledgement.
    pub(crate) fn request_capabilities(&mut self, capabilities: &str) -> TestResult {
        let acknowledged = self.send_until(&format!("CAP REQ :{capabilities}"), " ACK ")?;
        for capability in capabilities.split_whitespace() {
            assert_contains(&acknowledged, capability)?;
        }
        Ok(())
    }

    /// Requests the capabilities account creation and login need.
    pub(crate) fn negotiate_sasl(&mut self) -> TestResult {
        let advertised = self.capabilities()?;
        for capability in [
            "sasl=AGENC-OPAQUE",
            "agenc.ag/account-create=v1",
            "agenc.ag/account-credentials=v1",
        ] {
            assert_contains(&advertised, capability)?;
        }
        self.request_capabilities("agenc.ag/account-create agenc.ag/account-credentials sasl")
    }

    /// Ends capability negotiation, registers `nickname` and reads the
    /// welcome burst.
    pub(crate) fn complete_registration(&mut self, nickname: &str) -> TestResult<Vec<String>> {
        self.send(&format!("NICK {nickname}"))?;
        self.send(&format!("USER {nickname} 0 * :Fixture User"))?;
        self.send("CAP END")?;
        self.read_welcome(nickname)
    }

    /// Reads the welcome burst through the MOTD group and, after a SASL
    /// login, the authenticated account state that ends it.
    pub(crate) fn read_welcome(&mut self, nickname: &str) -> TestResult<Vec<String>> {
        let mut welcome =
            self.read_until(|line| line.contains(" 376 ") || line.contains(" 422 "))?;
        assert_contains(&welcome, &format!(" 001 {nickname} "))?;
        if self.logged_in {
            let account_state = read_account_state(self, nickname)?;
            self.account_state = Some(account_state.clone());
            welcome.push(account_state);
        }
        self.registered = Some(nickname.to_owned());
        Ok(welcome)
    }

    /// Registers `nickname`; a `NETWORK_UNAVAILABLE` refusal means the edge
    /// link is not ACTIVE yet and the attempt ends with the connection.
    pub(crate) fn try_register(&mut self, nickname: &str) -> TestResult<Registration> {
        self.send(&format!("NICK {nickname}"))?;
        self.send(&format!("USER {nickname} 0 * :{nickname} Person"))?;
        let mut lines = Vec::new();
        for _ in 0..TRANSCRIPT_LINES {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) => return Ok(Registration::Unavailable(lines)),
                Ok(_) => {}
                Err(error) if closed(&error) => return Ok(Registration::Unavailable(lines)),
                Err(error) => return Err(error.into()),
            }
            let line = line.trim_end_matches(['\r', '\n']).to_owned();
            let welcome = line.contains(" 376 ") || line.contains(" 422 ");
            let unavailable = line.contains("NETWORK_UNAVAILABLE");
            lines.push(line);
            if welcome {
                self.registered = Some(nickname.to_owned());
                return Ok(Registration::Welcome(lines));
            }
            if unavailable {
                return Ok(Registration::Unavailable(lines));
            }
        }
        Err(failure("registration exceeded its transcript bound"))
    }

    /// Requires the server to have closed the connection without a word.
    pub(crate) fn expect_closed_without_output(&mut self) -> TestResult {
        let mut byte = [0_u8; 1];
        match self.reader.read(&mut byte) {
            Ok(0) => Ok(()),
            Ok(_) => Err(failure("closed session returned unexpected output")),
            Err(error) if closed(&error) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    /// Every line the server sends before it closes the connection.
    pub(crate) fn shutdown_lines(&mut self) -> TestResult<Vec<String>> {
        let mut lines = Vec::new();
        loop {
            let mut line = String::new();
            match self.reader.read_line(&mut line) {
                Ok(0) => return Ok(lines),
                Ok(_) => {
                    lines.push(line.trim_end_matches(['\r', '\n']).to_owned());
                    if lines.len() > 128 {
                        return Err(failure("shutdown transcript exceeded 128 lines"));
                    }
                }
                Err(error) if !lines.is_empty() && closed(&error) => return Ok(lines),
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Sends `QUIT` and waits for the server's own close, so a step that
    /// reads durable state or opens the next session never races this
    /// connection's teardown.
    pub(crate) fn quit(mut self, reason: &str) -> TestResult {
        self.send(&format!("QUIT :{reason}"))?;
        let deadline = Instant::now() + REPLY_DEADLINE;
        for _ in 0..TRANSCRIPT_LINES {
            if Instant::now() > deadline {
                return Err(failure("a quitting connection did not close in time"));
            }
            if read_line(&mut self.reader).is_err() {
                return Ok(());
            }
        }
        Err(failure(
            "a quitting connection exceeded its transcript bound",
        ))
    }
}

fn closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
    )
}

pub(crate) fn read_line<R: BufRead>(reader: &mut R) -> TestResult<String> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Err(failure("transport closed before the expected reply"));
    }
    Ok(line.trim_end_matches(['\r', '\n']).to_owned())
}

pub(crate) fn read_until<R: BufRead>(
    reader: &mut R,
    mut complete: impl FnMut(&str) -> bool,
) -> TestResult<Vec<String>> {
    let mut lines = Vec::new();
    for _ in 0..TRANSCRIPT_LINES {
        let line = read_line(reader).map_err(|error| {
            failure(format!(
                "reply ended before its terminator ({error}); received {lines:?}"
            ))
        })?;
        let done = complete(&line);
        lines.push(line);
        if done {
            return Ok(lines);
        }
    }
    Err(failure("reply exceeded its transcript bound"))
}
