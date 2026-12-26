//! A chat client over TLS or WebSocket.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use agenc_relay_client_wire::{
    PayloadJoiner, ServerFramedLine, parse_server_message, split_payload,
};
use agenc_relay_conversations::login::{CHANNEL_BINDING_LABEL, ChannelBinding};
use agenc_relay_types::LoginMechanism;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};

use super::websocket::WebSocketClient;
use super::{
    Frames, IO_TIMEOUT, LOGIN_REFUSED, NodeFixture, START_TIMEOUT, TRANSCRIPT_LINES, TestResult,
    assert_contains, command, failure,
};

pub(crate) type TlsClient = StreamOwned<ClientConnection, TcpStream>;

/// How long one reply may take when other traffic is interleaved before it.
const REPLY_DEADLINE: Duration = Duration::from_secs(60);
/// The longest message of a relay in a login.
const MAX_LOGIN_ANSWER_BYTES: usize = 4_096;
/// The error of a login that ends without an answer of the account service. The service is at the
/// coordinator, and an edge cannot reach it without a link.
pub(crate) const AUTHORITY_UNAVAILABLE: &str = "the account service did not answer";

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
    socket.set_nodelay(true)?;
    Ok(socket)
}

/// Names a TLS connection, alike for both of its ends.
fn channel_binding(tls: &TlsClient) -> TestResult<ChannelBinding> {
    let label = CHANNEL_BINDING_LABEL.as_bytes();
    let context = Some(&[][..]);
    Ok(tls.conn.export_keying_material([0; 32], label, context)?)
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

/// Connects to a listener for browsers, which have a protocol of their own in TLS.
pub(crate) fn connect_https(fixture: &NodeFixture, address: SocketAddr) -> TestResult<TlsClient> {
    let mut config = (*fixture.client_config()?).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    connect_tls(address, &fixture.dns_name, Arc::new(config))
}

pub(crate) struct ArcClient {
    pub(crate) reader: BufReader<Box<dyn ClientIo>>,
    /// Whether the client is logged in. Its welcome ends with the account then.
    pub(crate) logged_in: bool,
    /// Names the TLS connection. A device signs it when it logs in.
    pub(crate) channel_binding: ChannelBinding,
}

/// The outcome of one registration attempt.
pub(crate) enum Registration {
    Welcome(Vec<String>),
    Unavailable(Vec<String>),
}

impl ArcClient {
    /// Connects as a program does.
    pub(crate) fn connect(fixture: &NodeFixture) -> TestResult<Self> {
        let config = fixture.client_config()?;
        let tls = connect_tls(fixture.public_address, &fixture.dns_name, config)?;
        Ok(Self::over(channel_binding(&tls)?, tls))
    }

    /// Connects as a page in a browser does, to the listener at `address`.
    pub(crate) fn connect_page(
        fixture: &NodeFixture,
        address: SocketAddr,
        frames: Frames,
    ) -> TestResult<Self> {
        let tls = connect_https(fixture, address)?;
        let binding = channel_binding(&tls)?;
        let page = WebSocketClient::upgrade(tls, &fixture.dns_name, frames)?;
        Ok(Self::over(binding, page))
    }

    fn over(channel_binding: ChannelBinding, stream: impl ClientIo + 'static) -> Self {
        Self {
            reader: BufReader::new(Box::new(stream)),
            logged_in: false,
            channel_binding,
        }
    }

    pub(crate) fn send(&mut self, command: &str) -> TestResult {
        let line = format!("{command}\r\n");
        self.reader.get_mut().write_all(line.as_bytes())?;
        self.reader.get_mut().flush()?;
        Ok(())
    }

    /// Reads one line; `expected` names it in the error.
    pub(crate) fn read_reply(&mut self, expected: &str) -> TestResult<String> {
        let line = self.next_line();
        let line = line.map_err(|error| failure(format!("{expected}: {error}")))?;
        line.ok_or_else(|| failure(format!("{expected}: the connection is closed")))
    }

    /// The next line, or `None` if the connection is closed. The relay sends nothing that a client
    /// cannot read.
    fn next_line(&mut self) -> io::Result<Option<String>> {
        let mut line = String::new();
        if self.reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        // A relay that was killed may have sent only a part of its last line.
        if let Some(line) = line.strip_suffix("\r\n") {
            let read = ServerFramedLine::new(line).map(parse_server_message);
            assert!(matches!(read, Ok(Ok(_))), "{read:?}: {line}");
            return Ok(Some(line.to_owned()));
        }
        Ok(Some(line))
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
            let line = self
                .read_reply("the last line that was expected")
                .map_err(|error| failure(format!("{error}; received {lines:?}")))?;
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

    /// Reads the complete `CAP LS 302` advertisement.
    pub(crate) fn capabilities(&mut self) -> TestResult<Vec<String>> {
        self.send("CAP LS 302")?;
        self.read_until(|line| command(line) == "CAP" && line.contains(" LS :"))
    }

    /// Requests `capabilities` and requires each in the acknowledgement.
    pub(crate) fn request_capabilities(&mut self, capabilities: &str) -> TestResult {
        let acknowledged = self.send_until(&format!("CAP REQ :{capabilities}"), " ACK ")?;
        for capability in capabilities.split_whitespace() {
            assert_contains(&acknowledged, capability)?;
        }
        Ok(())
    }

    /// Requests the capability that account creation and login need.
    pub(crate) fn negotiate_sasl(&mut self) -> TestResult {
        let advertised = self.capabilities()?;
        for mechanism in LoginMechanism::ALL {
            assert_contains(&advertised, mechanism.name())?;
        }
        self.request_capabilities("sasl")
    }

    /// Starts a login.
    pub(crate) fn choose_mechanism(&mut self, mechanism: LoginMechanism) -> TestResult {
        self.send(&format!("AUTHENTICATE {}", mechanism.name()))?;
        let ready = self.read_reply("start of a login")?;
        if ready.ends_with(" AUTHENTICATE +") {
            Ok(())
        } else {
            Err(failure(format!("the login did not start: {ready}")))
        }
    }

    /// Sends one of the two messages of a login. Returns the message that the relay answers with
    /// and, after the last one, whether the client is logged in.
    pub(crate) fn exchange_login_message(
        &mut self,
        message: &[u8],
        is_last: bool,
    ) -> TestResult<(Vec<u8>, bool)> {
        self.send_login_message(message)?;
        let mut joiner = PayloadJoiner::new(MAX_LOGIN_ANSWER_BYTES);
        let mut answer = None;
        loop {
            let line = self.read_reply("answer to a login")?;
            let ends = match command(&line) {
                "AUTHENTICATE" => {
                    let chunk = line.rsplit(' ').next().unwrap_or_default();
                    answer = joiner.push(chunk)?;
                    answer.is_some() && !is_last
                }
                "903" | "904" => true,
                "FAIL" => false,
                _ => return Err(failure(format!("not an answer to a login: {line}"))),
            };
            if ends {
                let answer = answer
                    .take()
                    .ok_or_else(|| failure(format!("{AUTHORITY_UNAVAILABLE}: {line}")))?;
                return Ok((answer.to_vec(), command(&line) == "903"));
            }
        }
    }

    /// Sends the last message of a device. It hears only whether it is logged in.
    pub(crate) fn finish_device_login(&mut self, message: &[u8]) -> TestResult {
        self.send_login_message(message)?;
        let end = self.read_reply("end of a device login")?;
        self.logged_in = command(&end) == "903";
        if self.logged_in {
            Ok(())
        } else {
            Err(failure(format!("{LOGIN_REFUSED}: {end}")))
        }
    }

    fn send_login_message(&mut self, message: &[u8]) -> TestResult {
        for chunk in split_payload(message) {
            self.send(&format!("AUTHENTICATE {}", chunk.as_str()))?;
        }
        Ok(())
    }

    /// Ends capability negotiation, registers `nickname` and reads the
    /// welcome burst.
    pub(crate) fn complete_registration(&mut self, nickname: &str) -> TestResult<Vec<String>> {
        self.send(&format!("NICK {nickname}"))?;
        self.send(&format!("USER {nickname} 0 * :Fixture User"))?;
        self.send("CAP END")?;
        self.read_welcome(nickname)
    }

    /// Reads the welcome burst through the MOTD group and, after a login, the
    /// authenticated account state that ends it.
    pub(crate) fn read_welcome(&mut self, nickname: &str) -> TestResult<Vec<String>> {
        let mut welcome =
            self.read_until(|line| line.contains(" 376 ") || line.contains(" 422 "))?;
        assert_contains(&welcome, &format!(" 001 {nickname} "))?;
        if self.logged_in {
            let account_state = self.read_reply("authenticated account state")?;
            if !account_state.contains(&format!(" 900 {nickname} {nickname}!")) {
                return Err(failure(format!("not the account state: {account_state}")));
            }
            welcome.push(account_state);
        }
        Ok(welcome)
    }

    /// Registers `nickname`; a refusal because of the network means the edge
    /// link is not ACTIVE yet and the attempt ends with the connection.
    pub(crate) fn try_register(&mut self, nickname: &str) -> TestResult<Registration> {
        self.send(&format!("NICK {nickname}"))?;
        self.send(&format!("USER {nickname} 0 * :{nickname} Person"))?;
        let mut lines = Vec::new();
        for _ in 0..TRANSCRIPT_LINES {
            let line = match self.next_line() {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(Registration::Unavailable(lines)),
                Err(error) if closed(&error) => return Ok(Registration::Unavailable(lines)),
                Err(error) => return Err(error.into()),
            };
            let welcome = line.contains(" 376 ") || line.contains(" 422 ");
            let unavailable = line.contains("The network is unavailable");
            lines.push(line);
            if welcome {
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
            match self.next_line() {
                Ok(None) => return Ok(lines),
                Ok(Some(line)) => {
                    lines.push(line);
                    if lines.len() > 128 {
                        return Err(failure("shutdown transcript exceeded 128 lines"));
                    }
                }
                Err(error) if !lines.is_empty() && closed(&error) => return Ok(lines),
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Requires the server to say that an operator ended the session, and to close the connection.
    pub(crate) fn expect_removal(&mut self) -> TestResult {
        let lines = self.shutdown_lines()?;
        match lines.last() {
            Some(line) if line.ends_with("ERROR :removed by operator") => Ok(()),
            last => Err(failure(format!("the last line was {last:?}"))),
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
            if !matches!(self.next_line(), Ok(Some(_))) {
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
