use std::io;
use std::time::Duration;

use agenc_relay_client_wire::{FramingError, MessageParseError, ParsedMessage, WireMessage};
use agenc_relay_conversations::framing::{Incoming, Line, Outgoing};
use tokio::io::{
    AsyncBufReadExt as _, AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
    DuplexStream,
};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

use super::*;
use crate::budget::{
    BoundedMemoryCharges, CLIENT_CONNECTION_BASE_BYTES, MemoryBudget, MemoryBudgetPort as _,
    MemoryCharge,
};
use crate::cancel::CancellationToken;
use crate::connection::sink::ClientSink;
use crate::connection::supervisor::{
    AdmissionLease, AdmittedConnection, ConnectionLimits, ConnectionPolicy, ConnectionResources,
    run_connection,
};
use crate::purpose::ListenerPurpose;
use crate::state_core::client_input::ClientInputs;
use crate::state_core::close_notice::CloseNotice;
use crate::state_core::fanout::{FanoutFrame, FanoutRequest, FanoutTarget, reserve};
use crate::state_core::inbox::{
    ConnectionCloseInbox, ConnectionOpenOutcome, SourceAddressKey, StateCoreMessage,
    connection_close_channel,
};

pub(super) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(super) const RELAY: &str = "relay.test";
pub(super) const CONNECTION: ConnectionGeneration = ConnectionGeneration::new(7);
/// The clock jumps, so this takes no time.
const LONG: Duration = Duration::from_secs(3_600);
/// The most bytes in one line of an object.
pub(super) const LINE: usize = 6_144;

/// How a connection is made.
pub(super) struct Options {
    /// The most bytes of a request.
    pub(super) allowance: usize,
    /// The memory for objects, in bytes.
    pub(super) memory: u64,
    /// How many bytes are on their way in each direction before the sender has to wait.
    pub(super) pipe: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            allowance: 655_360,
            memory: 1 << 26,
            pipe: 1 << 24,
        }
    }
}

/// A request that the state owner got.
pub(super) struct Asked {
    pub(super) number: u32,
    pub(super) bytes: Arc<[u8]>,
    pub(super) memory: MemoryPermit,
}

/// A running connection.
pub(super) struct Connection {
    client: BufReader<DuplexStream>,
    pub(super) sink: Arc<dyn ClientSink>,
    pub(super) requests: mpsc::Receiver<ServiceRequest>,
    inputs: ClientInputs,
    budget: Arc<MemoryBudget>,
    /// For lines of the chat, which are not what these tests look at.
    chat_budget: Arc<MemoryBudget>,
    pub(super) token: CancellationToken,
    pub(super) running: JoinHandle<CloseReason>,
    _closes: ConnectionCloseInbox,
}

impl Connection {
    pub(super) async fn open() -> TestResult<Self> {
        Self::with(Options::default()).await
    }

    pub(super) async fn with(options: Options) -> TestResult<Self> {
        let (relay, client) = tokio::io::duplex(options.pipe);
        Self::over(relay, client, options).await
    }

    /// Runs a connection over `relay`. The test reads and writes its lines at `client`.
    pub(super) async fn over(
        relay: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        client: DuplexStream,
        options: Options,
    ) -> TestResult<Self> {
        let budget = Arc::new(MemoryBudget::new(
            CLIENT_CONNECTION_BASE_BYTES + options.memory,
        ));
        let base = MemoryCharge::fixed(CLIENT_CONNECTION_BASE_BYTES);
        let resources = ConnectionResources {
            permits: budget.try_acquire_batch(BoundedMemoryCharges::new(&[base])?)?,
            global_slot: None,
            listener_slot: Arc::new(Semaphore::new(1)).try_acquire_owned()?,
        };
        let (close_port, closes) = connection_close_channel();
        let close_permit = close_port.try_reserve().map_err(|()| "no permit")?;
        let token = CancellationToken::root();
        let (inbox, mut opened) = mpsc::channel(1);
        let connection = run_connection(
            relay,
            AdmittedConnection {
                generation: CONNECTION,
                purpose: ListenerPurpose::ClientTls,
                source: SourceAddressKey::ipv4([127, 0, 0, 1]),
            },
            resources,
            ConnectionPolicy {
                started: None,
                channel_binding: None,
                limits: ConnectionLimits::DEFAULT,
                runtime_config: None,
            },
            inbox,
            token.child()?,
            AdmissionLease::new(Box::new(|| {}), close_permit),
        );
        let running = tokio::spawn(async { connection.await.reason });
        let Some(StateCoreMessage::Opened {
            sink,
            acknowledgement,
            ..
        }) = opened.recv().await
        else {
            return Err("the connection does not open".into());
        };

        let chat_budget = Arc::new(MemoryBudget::new(1 << 24));
        CloseNotice::default().arm(&*sink, RELAY, &*chat_budget);
        let (sender, requests) = mpsc::channel(4);
        let port = RequestPort::new(
            sender,
            BackingReservationPort::new(Arc::clone(&budget)),
            RELAY,
        );
        let chat_memory = BackingReservationPort::new(Arc::clone(&chat_budget));
        let inputs = ClientInputs::new(1, chat_memory)?.with_requests(port);
        let input = ConnectionOpenOutcome::AcceptedInput(inputs.open(CONNECTION)?);
        acknowledgement
            .send(input)
            .map_err(|_| "the connection is gone")?;
        sink.allow_requests(options.allowance);
        let connection = Self {
            client: BufReader::new(client),
            sink,
            requests,
            inputs,
            budget,
            chat_budget,
            token,
            running,
            _closes: closes,
        };
        connection.settle().await;
        Ok(connection)
    }

    /// Waits until the relay can do nothing more.
    pub(super) async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    /// The memory that objects occupy.
    pub(super) fn memory(&self) -> u64 {
        self.budget
            .charged()
            .saturating_sub(CLIENT_CONNECTION_BASE_BYTES)
    }

    // The client.

    pub(super) async fn send(&mut self, line: &str) -> TestResult {
        Ok(self
            .client
            .write_all(format!("{line}\r\n").as_bytes())
            .await?)
    }

    pub(super) async fn send_object(&mut self, number: u32, bytes: &[u8]) -> TestResult {
        for line in object_lines(number, bytes)? {
            self.send(&line).await?;
        }
        Ok(())
    }

    /// The next line that the client reads, or `None` at the end.
    pub(super) async fn read(&mut self) -> TestResult<Option<String>> {
        let mut line = String::new();
        let read = tokio::time::timeout(LONG, self.client.read_line(&mut line));
        if read.await?? == 0 {
            return Ok(None);
        }
        let line = line.strip_suffix("\r\n").ok_or("a line without an end")?;
        Ok(Some(line.to_owned()))
    }

    /// The next line that the client reads, if it is one of the chat.
    pub(super) async fn read_chat(&mut self) -> TestResult<String> {
        let line = self.read().await?.ok_or("the connection has ended")?;
        if line.contains(" CONV ") {
            return Err(format!("the line of an object: {line:.40}").into());
        }
        Ok(line)
    }

    /// The object that the client reads next, if no other line stands in between.
    pub(super) async fn read_object(&mut self) -> TestResult<(u32, Vec<u8>)> {
        let mut incoming = Incoming::new(&[Kind::Client]);
        loop {
            let line = self.read().await?.ok_or("the connection has ended")?;
            let text = line.strip_prefix(":relay.test CONV ").ok_or("other line")?;
            let object = incoming.push(&Line::parse(text)?, 655_360, |_| true)?;
            if let Some(object) = object {
                return Ok((object.id, object.bytes.ok_or("no memory")?));
            }
        }
    }

    /// Reads everything until the relay ends the connection.
    pub(super) async fn read_to_end(&mut self) -> TestResult<Vec<String>> {
        let mut lines = Vec::new();
        while let Some(line) = self.read().await? {
            lines.push(line);
        }
        Ok(lines)
    }

    /// The client goes away. What is left can still be asked for its memory.
    pub(super) fn leave(&mut self) {
        let (nobody, _) = tokio::io::duplex(1);
        self.client = BufReader::new(nobody);
    }

    // The state owner.

    /// The next request, for which the relay may have had no memory.
    pub(super) async fn next_request(&mut self) -> TestResult<ServiceRequest> {
        let request = tokio::time::timeout(LONG, self.requests.recv()).await?;
        Ok(request.ok_or("the connection takes no requests")?)
    }

    /// The next request.
    pub(super) async fn request(&mut self) -> TestResult<Asked> {
        let ServiceRequest { number, object, .. } = self.next_request().await?;
        let (bytes, memory) = object.ok_or("the request is lost")?.into_parts();
        Ok(Asked {
            number,
            bytes,
            memory: memory.ok_or("a request takes memory")?,
        })
    }

    async fn next_line(&self) -> TestResult<Box<ParsedMessage>> {
        match tokio::time::timeout(LONG, self.inputs.recv()).await? {
            StateCoreMessage::Line { message, .. } => Ok(message),
            _ => Err("this is no line".into()),
        }
    }

    /// Ends the connection because of a line of an object that the reader could not take.
    pub(super) async fn refuse_broken_object(&mut self) -> TestResult {
        let fault = self.next_line().await?.fault();
        let broken = MessageParseError::Framing(FramingError::BrokenObject);
        if fault != Some(broken) {
            return Err(format!("the line has the fault {fault:?}").into());
        }
        // The rest is not read any more, however much it is.
        self.send_object(100, &object(LINE)).await?;
        self.settle().await;
        assert!(!self.running.is_finished(), "the last word is not said yet");
        self.sink.close_at_once(CloseReason::ProtocolError);
        assert_eq!(self.end().await?, CloseReason::ProtocolError);
        Ok(())
    }

    /// The text of the next line of the chat.
    pub(super) async fn chat(&self) -> TestResult<String> {
        let message = self.next_line().await?;
        let mut words = vec![message.command()];
        words.extend(message.parameters().iter().map(String::as_str));
        Ok(words.join(" "))
    }

    /// Whether the state owner has got everything that was sent to it.
    pub(super) fn is_quiet(&mut self) -> bool {
        self.requests.is_empty() && self.inputs.len() == 0
    }

    pub(super) fn answer(&self, number: u32, bytes: &[u8]) -> TestResult {
        let memory = BackingReservationPort::new(Arc::clone(&self.budget)).reserve(bytes.len())?;
        let answer = ServiceObject::new(bytes, Some(memory));
        self.sink.answer(number, answer);
        Ok(())
    }

    /// Queues a line of the chat.
    pub(super) fn say(&self, text: &str) -> TestResult {
        let target = FanoutTarget {
            generation: CONNECTION,
            sink: Arc::clone(&self.sink),
        };
        let message = WireMessage::new(RELAY, "NOTICE", &["*"], Some(text))?;
        let frame = FanoutFrame::new(message, vec![0])?;
        let request = FanoutRequest::new(vec![target], vec![frame])?;
        let reserved = reserve(&request, &*self.chat_budget).map_err(|_| "no room")?;
        reserved.commit();
        Ok(())
    }

    /// Takes the lines of the chat until the connection ends, and closes it if the client has left.
    /// Returns why it has ended.
    pub(super) async fn end(&mut self) -> TestResult<CloseReason> {
        loop {
            let line = tokio::select! {
                line = self.inputs.recv() => line,
                reason = &mut self.running => return Ok(reason?),
            };
            if let StateCoreMessage::Line { message, .. } = line
                && message.fault() == Some(MessageParseError::EndOfStream)
            {
                self.sink.close_after_flush(CloseReason::TransportLoss);
            }
        }
    }

    /// The memory that is not given back although the connection has ended.
    pub(super) fn lost_memory(self) -> u64 {
        let Self {
            budget,
            _closes: closes,
            requests,
            ..
        } = self;
        // What the state owner had not taken goes with it.
        drop((closes, requests));
        budget.charged()
    }
}

/// Bytes that differ from each other.
pub(super) fn object(length: usize) -> Vec<u8> {
    let numbers = (0_u32..).flat_map(u32::to_be_bytes);
    numbers.take(length).collect()
}

pub(super) fn object_lines(number: u32, bytes: &[u8]) -> TestResult<Vec<String>> {
    let lines = Outgoing::new(Kind::Client, number, bytes.into())?;
    Ok(lines.map(|line| format!("CONV {line}")).collect())
}

/// Translates between the lines of a test and the messages of a WebSocket, as a browser would.
pub(super) async fn browse(lines: DuplexStream, socket: DuplexStream) -> io::Result<()> {
    let (lines, mut to_test) = tokio::io::split(lines);
    let (mut from_relay, mut to_relay) = tokio::io::split(socket);
    let sending = async {
        let mut lines = BufReader::new(lines);
        let mut line = Vec::new();
        while lines.read_until(b'\n', &mut line).await? != 0 {
            to_relay.write_all(&message(line.trim_ascii_end())).await?;
            line.clear();
        }
        io::Result::Ok(())
    };
    let receiving = async {
        loop {
            let length = match from_relay.read_u16().await? {
                // The relay closes the WebSocket.
                0x8800..=0x887f => return Ok(()),
                0x817e => from_relay.read_u16().await?,
                short @ 0x8100..=0x817d => short & 0x7f,
                _ => return Err(io::ErrorKind::InvalidData.into()),
            };
            let mut text = vec![0; usize::from(length)];
            from_relay.read_exact(&mut text).await?;
            text.extend(b"\r\n");
            to_test.write_all(&text).await?;
        }
    };
    tokio::select! {
        received = receiving => received,
        Err(failed) = sending => Err(failed),
    }
}

/// One text message of a browser.
fn message(text: &[u8]) -> Vec<u8> {
    let mask = [11, 22, 33, 44];
    let length = u16::try_from(text.len()).unwrap_or(u16::MAX);
    let mut message = vec![0x81];
    match u8::try_from(length) {
        Ok(length) if length < 126 => message.push(0x80 | length),
        _ => {
            message.push(0xfe);
            message.extend(length.to_be_bytes());
        }
    }
    message.extend(mask);
    let masked = text.iter().zip(mask.iter().cycle());
    message.extend(masked.map(|(byte, mask)| byte ^ mask));
    message
}
