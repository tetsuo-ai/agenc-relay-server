//! One connection by itself. The test plays the owner, and the time is not the real one.
#![forbid(unsafe_code)]

use std::io::ErrorKind;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use agenc_relay_admin::{AdminPeer, MAX_ADMIN_LINE_BYTES};
use tokio::io::{
    AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::super::connection::{AdminMessage, AdminOutput};
use super::super::*;
use super::running::resources;
use super::support::{OPERATOR, TestResult, soon};
use crate::budget::{BoundedMemoryCharges, MemoryBudget, MemoryBudgetPort as _, MemoryCharge};
use crate::cancel::CancellationToken;
use crate::connection::{ConnectionExit, ConnectionGeneration};
use crate::purpose::ListenerPurpose;
use crate::state_core::inbox::CloseReason;
use crate::test_support::audit::relay;

const GENERATION: ConnectionGeneration = ConnectionGeneration::new(7);
const GREETING: &str = "hello\r\n";
const LOGIN_TIME: Duration = Duration::from_secs(30);
const IDLE_TIME: Duration = Duration::from_secs(15 * 60);
const WRITING_TIME: Duration = Duration::from_secs(30);

/// A connection between the operator and the owner, who are both the test.
struct Bench {
    /// The operator's end.
    operator: DuplexStream,
    inbox: AdminInbox,
    output: mpsc::Sender<AdminOutput>,
    /// What the connection holds is charged to it.
    budget: MemoryBudget,
    token: CancellationToken,
    task: JoinHandle<ConnectionExit>,
}

/// Starts a connection. The result is its task, the owner's side and a token that ends it.
fn start<T>(
    transport: T,
    budget: &MemoryBudget,
) -> TestResult<(JoinHandle<ConnectionExit>, AdminInbox, CancellationToken)>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (port, inbox) = admin_transport_channel(relay());
    let token = CancellationToken::root();
    let start = AdminConnectionStart {
        generation: GENERATION,
        purpose: ListenerPurpose::AdminLocal,
        resources: resources(budget)?,
        peer: OPERATOR.peer(),
        port,
        token: token.child()?,
    };
    let task = tokio::spawn(run_admin_connection(transport, start));
    Ok((task, inbox, token))
}

/// The next thing that the connection tells the owner.
async fn told(inbox: &mut AdminInbox) -> TestResult<AdminMessage> {
    let (generation, message) = soon(inbox.recv()).await?.ok_or("nobody is there")?;
    assert_eq!(generation, GENERATION);
    Ok(message)
}

fn lines(lines: &[&str], close: Option<CloseReason>) -> AdminOutput {
    AdminOutput {
        lines: lines.iter().map(|line| (*line).to_owned()).collect(),
        memory: None,
        close,
    }
}

/// Lets everybody go on until all wait.
async fn rest() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

impl Bench {
    /// A connection that can hold so many bytes on their way to the operator.
    async fn with_room(room: usize) -> TestResult<Self> {
        let (operator, transport) = tokio::io::duplex(room);
        let budget = MemoryBudget::new(1_000);
        let (task, mut inbox, token) = start(transport, &budget)?;
        let AdminMessage::Opened {
            peer: AdminPeer::Local { uid, .. },
            purpose,
            output,
        } = told(&mut inbox).await?
        else {
            return Err("the connection is not announced".into());
        };
        assert_eq!(uid, 1_000);
        assert_eq!(purpose, ListenerPurpose::AdminLocal);
        assert_eq!(budget.charged(), 1);
        Ok(Self {
            operator,
            inbox,
            output,
            budget,
            token,
            task,
        })
    }

    /// A connection on which the owner has said hello.
    async fn greeted() -> TestResult<Self> {
        let mut bench = Self::with_room(64 * 1_024).await?;
        bench.answer(GREETING).await?;
        Ok(bench)
    }

    /// Sends a line to the operator, who reads it.
    async fn answer(&mut self, line: &str) -> TestResult {
        self.say(lines(&[line], None))?;
        self.reads(line).await
    }

    fn say(&self, output: AdminOutput) -> TestResult {
        self.output.try_send(output).map_err(|_| "no room".into())
    }

    /// The operator reads exactly this.
    async fn reads(&mut self, text: &str) -> TestResult {
        let mut bytes = vec![0; text.len()];
        soon(self.operator.read_exact(&mut bytes)).await??;
        assert_eq!(String::from_utf8(bytes)?, text);
        Ok(())
    }

    async fn send(&mut self, text: &str) -> TestResult {
        Ok(soon(self.operator.write_all(text.as_bytes())).await??)
    }

    /// The owner gets exactly this line.
    async fn gets(&mut self, line: &str) -> TestResult {
        let AdminMessage::Line(bytes) = told(&mut self.inbox).await? else {
            return Err("no line".into());
        };
        assert_eq!(String::from_utf8(bytes)?, line);
        Ok(())
    }

    /// Waits for the end, of which the owner hears. The result is what the operator still reads,
    /// why the connection ended, and how long this took.
    async fn end(mut self) -> TestResult<(String, CloseReason, Duration)> {
        let start = Instant::now();
        // No connection may be silent for so long.
        let message = tokio::time::timeout(IDLE_TIME * 2, self.inbox.recv()).await;
        let message = message.map_err(|_| "it does not end")?;
        assert!(matches!(message, Some((GENERATION, AdminMessage::Closed))));
        let time = start.elapsed();
        let mut rest = String::new();
        soon(self.operator.read_to_string(&mut rest)).await??;
        let exit = soon(self.task).await??;
        assert_eq!(exit.generation, GENERATION);
        assert_eq!(exit.purpose, ListenerPurpose::AdminLocal);
        // It gives back what it had.
        assert_eq!(self.budget.charged(), 0);
        assert!(soon(self.inbox.recv()).await?.is_none());
        Ok((rest, exit.reason, time))
    }

    /// Like [`Self::end`] for an end that comes without a word.
    async fn end_in_silence(self) -> TestResult<(CloseReason, Duration)> {
        let (rest, reason, time) = self.end().await?;
        assert_eq!(rest, "");
        Ok((reason, time))
    }
}

#[tokio::test(start_paused = true)]
async fn the_owner_gets_one_line_at_a_time() -> TestResult {
    let mut bench = Bench::with_room(64 * 1_024).await?;
    bench.send("one\r\ntwo\r\n\r\n").await?;
    for (answer, line) in [
        (GREETING, "one\r\n"),
        ("1\r\n", "two\r\n"),
        ("2\r\n", "\r\n"),
    ] {
        rest().await;
        assert!(bench.inbox.try_recv().is_err());
        bench.answer(answer).await?;
        bench.gets(line).await?;
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_line_that_is_none_ends_the_connection() -> TestResult {
    let too_long = "x".repeat(MAX_ADMIN_LINE_BYTES - 1) + "\r\n";
    for (line, is_cut_off) in [
        ("hello\n", false),
        ("\n", false),
        (&too_long, false),
        ("hello", true),
        ("hello\r", true),
    ] {
        let mut bench = Bench::greeted().await?;
        bench.send(line).await?;
        if is_cut_off {
            bench.operator.shutdown().await?;
        }
        let (reason, _) = bench.end_in_silence().await?;
        assert_eq!(reason, CloseReason::ProtocolError, "{line:.10}");
    }
    let longest = "x".repeat(MAX_ADMIN_LINE_BYTES - 2) + "\r\n";
    let mut bench = Bench::greeted().await?;
    bench.send(&longest).await?;
    bench.gets(&longest).await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_operator_can_leave_after_an_answer() -> TestResult {
    let mut bench = Bench::greeted().await?;
    bench.send("one\r\n").await?;
    bench.gets("one\r\n").await?;
    bench.answer("1\r\n").await?;
    bench.operator.shutdown().await?;
    let (reason, _) = bench.end_in_silence().await?;
    assert_eq!(reason, CloseReason::SessionEnded);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_operator_has_half_a_minute_to_log_in() -> TestResult {
    let mut bench = Bench::greeted().await?;
    let start = Instant::now();
    tokio::time::sleep(LOGIN_TIME / 2).await;
    // Half a line does not count.
    bench.send("one").await?;
    let (reason, _) = bench.end_in_silence().await?;
    assert_eq!(reason, CloseReason::Deadline);
    let time = start.elapsed();
    assert!(
        time >= LOGIN_TIME && time < LOGIN_TIME * 11 / 10,
        "{time:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_operator_can_be_silent_for_a_quarter_of_an_hour() -> TestResult {
    let mut bench = Bench::greeted().await?;
    for _ in 0..3 {
        bench.send("one\r\n").await?;
        bench.gets("one\r\n").await?;
        // Nobody blames the operator for the time that the owner needs.
        tokio::time::sleep(IDLE_TIME * 2).await;
        bench.answer("1\r\n").await?;
        tokio::time::sleep(IDLE_TIME * 9 / 10).await;
    }
    bench.send("one\r\n").await?;
    bench.gets("one\r\n").await?;
    bench.answer("1\r\n").await?;
    let (reason, time) = bench.end_in_silence().await?;
    assert_eq!(reason, CloseReason::Deadline);
    assert!(time >= IDLE_TIME && time < IDLE_TIME * 11 / 10, "{time:?}");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_operator_has_half_a_minute_to_read_a_line() -> TestResult {
    let line = "12345678\r\n";
    let mut bench = Bench::with_room(line.len()).await?;
    bench.say(lines(&[line; 5], None))?;
    for _ in 0..3 {
        tokio::time::sleep(WRITING_TIME * 9 / 10).await;
        bench.reads(line).await?;
    }
    // The fourth line is on its way, and the fifth one has to wait.
    let (rest, reason, time) = bench.end().await?;
    assert_eq!(reason, CloseReason::WriteStall);
    assert_eq!(rest, line);
    assert!(
        time >= WRITING_TIME && time < WRITING_TIME * 11 / 10,
        "{time:?}"
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_memory_for_an_answer_is_free_when_it_is_written() -> TestResult {
    let line = "12345678\r\n";
    for is_read in [true, false] {
        let mut bench = Bench::with_room(line.len()).await?;
        let answers = MemoryBudget::new(100);
        let charges = BoundedMemoryCharges::new(&[MemoryCharge::fixed(100)])?;
        let output = AdminOutput {
            memory: Some(answers.try_acquire_batch(charges)?),
            ..lines(&[line; 3], None)
        };
        bench.say(output)?;
        rest().await;
        assert_eq!(answers.charged(), 100);
        if is_read {
            bench.reads(&line.repeat(2)).await?;
            rest().await;
        } else {
            assert_eq!(bench.end().await?.1, CloseReason::WriteStall);
        }
        assert_eq!(answers.charged(), 0);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn half_a_line_waits_for_the_other_half() -> TestResult {
    let mut bench = Bench::greeted().await?;
    bench.send("on").await?;
    rest().await;
    bench.answer("by the way\r\n").await?;
    bench.send("e\r\n").await?;
    bench.gets("one\r\n").await?;

    // Neither half is too long, but the line is.
    let half = "x".repeat(MAX_ADMIN_LINE_BYTES / 2);
    bench.answer("1\r\n").await?;
    bench.send(&half).await?;
    rest().await;
    bench.answer("by the way\r\n").await?;
    bench.send(&(half + "\r\n")).await?;
    let (reason, _) = bench.end_in_silence().await?;
    assert_eq!(reason, CloseReason::ProtocolError);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn the_owner_ends_the_connection_with_a_last_line() -> TestResult {
    let mut bench = Bench::greeted().await?;
    bench.send("one\r\n").await?;
    bench.gets("one\r\n").await?;
    bench.send("two\r\n").await?;
    bench.say(lines(&["1\r\n"], None))?;
    bench.say(lines(&["bye\r\n"], Some(CloseReason::Refused)))?;
    let (rest, reason, time) = bench.end().await?;
    assert_eq!(rest, "1\r\nbye\r\n");
    assert_eq!(reason, CloseReason::Refused);
    assert_eq!(time, Duration::ZERO);
    Ok(())
}

/// The owner ends only with the relay.
#[tokio::test(start_paused = true)]
async fn a_connection_ends_without_an_owner() -> TestResult {
    // Before the connection could tell of itself.
    let (mut operator, transport) = tokio::io::duplex(1_024);
    let (task, inbox, _token) = start(transport, &MemoryBudget::new(1))?;
    drop(inbox);
    assert_eq!(soon(task).await??.reason, CloseReason::Shutdown);
    assert_eq!(operator.read(&mut [0]).await?, 0);

    // While it waits for an answer.
    let mut bench = Bench::greeted().await?;
    bench.output = mpsc::channel(1).0;
    let (reason, time) = bench.end_in_silence().await?;
    assert_eq!((reason, time), (CloseReason::Shutdown, Duration::ZERO));

    // When the operator says something.
    let mut bench = Bench::greeted().await?;
    bench.inbox.close();
    bench.send("one\r\n").await?;
    assert_eq!(soon(bench.task).await??.reason, CloseReason::Shutdown);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_connection_ends_with_its_listener() -> TestResult {
    let line = "12345678\r\n";
    // While it waits for an answer, for a line and for the operator to read.
    for step in 0..3 {
        let mut bench = Bench::with_room(line.len()).await?;
        match step {
            0 => {}
            1 => bench.answer(line).await?,
            _ => bench.say(lines(&[line; 3], None))?,
        }
        rest().await;
        bench.token.cancel();
        let (_, reason, time) = bench.end().await?;
        assert_eq!((reason, time), (CloseReason::Shutdown, Duration::ZERO));
    }
    Ok(())
}

/// The reading half of a connection that breaks off.
struct Broken;

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(ErrorKind::ConnectionReset.into()))
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_can_break_off() -> TestResult {
    let transport = tokio::io::join(Broken, tokio::io::sink());
    let (task, mut inbox, _token) = start(transport, &MemoryBudget::new(1))?;
    let AdminMessage::Opened { output, .. } = told(&mut inbox).await? else {
        return Err("the connection is not announced".into());
    };
    assert!(output.try_send(lines(&[GREETING], None)).is_ok());
    assert_eq!(soon(task).await??.reason, CloseReason::TransportLoss);

    // Nobody can write to an operator who is gone.
    let Bench {
        operator,
        output,
        task,
        ..
    } = Bench::greeted().await?;
    drop(operator);
    assert!(output.try_send(lines(&[GREETING], None)).is_ok());
    assert_eq!(soon(task).await??.reason, CloseReason::TransportLoss);
    Ok(())
}
