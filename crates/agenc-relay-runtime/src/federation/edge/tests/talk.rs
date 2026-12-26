//! Clients that talk to each other while a relay has other work, and what that work costs.

use std::time::{Duration, Instant};

use agenc_relay_admin::StatsSelector;

use super::*;
use crate::state_core::admin::AdminCorePort;
use crate::test_support::WorkingTime;

/// So many take turns that nobody speaks more often than the relay allows.
const SPEAKERS: u64 = 10;
/// The time from one message to the next.
const PAUSE: Duration = Duration::from_millis(20);
/// So often everybody shows that they are still there. A relay waits longer for the answer to its
/// `PING`.
const SIGN_OF_LIFE: Duration = Duration::from_secs(15);
/// A relay that stores nothing during so many messages has nothing left to do.
const QUIET: usize = 10;

/// Lets everybody show that they are still there, if it is time. A relay ends a connection that is
/// silent for long or does not answer its `PING`. A `PONG` asks for nothing, so no answer to it
/// gets among the others.
pub(crate) async fn stay<'a>(
    seen: &mut Instant,
    clients: impl IntoIterator<Item = &'a mut Client>,
) -> TestResult {
    if seen.elapsed() < SIGN_OF_LIFE {
        return Ok(());
    }
    *seen = Instant::now();
    for client in clients {
        let lines = client.sink.lines();
        let asked = lines
            .iter()
            .rev()
            .find_map(|line| line.split_once("PING :"));
        let token = asked.map_or("here", |(_, token)| token);
        client.line(&format!("PONG :{token}")).await?;
    }
    Ok(())
}

/// Clients of one relay that talk in a channel.
pub(crate) struct Others {
    speakers: Vec<Client>,
    listener: Client,
    spoken: usize,
    seen: Instant,
}

impl Others {
    pub(crate) async fn new(inbox: &mpsc::Sender<StateCoreMessage>) -> TestResult<Self> {
        let mut speakers = Vec::new();
        for number in 1..=SPEAKERS {
            speakers.push(join(inbox, number, &format!("speaker{number}")).await?);
        }
        Ok(Self {
            speakers,
            listener: join(inbox, SPEAKERS + 1, "listener").await?,
            spoken: 0,
            seen: Instant::now(),
        })
    }

    /// Somebody says something and waits until the listener has it. Returns how long that took.
    pub(crate) async fn say(&mut self) -> TestResult<Duration> {
        tokio::time::sleep(PAUSE).await;
        self.spoken += 1;
        let text = self.last_words();
        let start = Instant::now();
        self.speaker()?.line(&text).await?;
        while !self.listener.sink.has_recent_line(&text) {
            if start.elapsed() > Duration::from_secs(600) {
                let last = self.speaker()?.sink.lines().pop();
                return Err(format!("nobody heard {last:?}").into());
            }
            let everybody = self.speakers.iter_mut().chain([&mut self.listener]);
            stay(&mut self.seen, everybody).await?;
            tokio::time::sleep(Duration::from_micros(200)).await;
        }
        Ok(start.elapsed())
    }

    /// Whose turn it is.
    fn speaker(&mut self) -> TestResult<&mut Client> {
        let count = self.speakers.len();
        let speaker = self.speakers.get_mut(self.spoken % count);
        speaker.ok_or_else(|| "a speaker".into())
    }

    /// The message that came last.
    pub(crate) fn last_words(&self) -> String {
        format!("PRIVMSG #talk :number {}.", self.spoken)
    }

    /// Talks until `work` is done. Returns the longest time that one message took.
    pub(crate) async fn talk_during<T>(
        &mut self,
        work: impl Future<Output = TestResult<T>>,
    ) -> TestResult<(T, Duration)> {
        let mut work = std::pin::pin!(work);
        let mut longest = Duration::ZERO;
        loop {
            let mut words = std::pin::pin!(self.say());
            tokio::select! {
                outcome = &mut work => {
                    let outcome = outcome?;
                    // The message under way counts too.
                    return Ok((outcome, longest.max(words.await?)));
                }
                spoken = &mut words => longest = longest.max(spoken?),
            }
        }
    }

    /// Talks until every channel but their own is gone, and so is everybody who was in one.
    pub(crate) async fn talk_until_alone(&mut self, relay: &Meter) -> TestResult<Duration> {
        let mut longest = Duration::ZERO;
        while relay.channels().await? > 1 {
            longest = longest.max(self.say().await?);
        }
        Ok(longest)
    }

    /// Talks until the relay has nothing left to store.
    pub(crate) async fn talk_until_quiet(&mut self, relay: &Meter) -> TestResult<Duration> {
        let mut longest = Duration::ZERO;
        let mut stored = relay.batches().await?;
        let mut quiet = 0;
        while quiet < QUIET {
            longest = longest.max(self.say().await?);
            let before = std::mem::replace(&mut stored, relay.batches().await?);
            quiet = if stored == before { quiet + 1 } else { 0 };
        }
        Ok(longest)
    }
}

async fn join(
    inbox: &mpsc::Sender<StateCoreMessage>,
    number: u64,
    nickname: &str,
) -> TestResult<Client> {
    let mut client = Client::open(inbox.clone(), number).await?;
    register(&mut client, nickname).await?;
    client.line("JOIN #talk").await?;
    client.wait_for(" 366 ").await?;
    Ok(client)
}

/// Prints what one step has cost a relay.
pub(crate) struct Meter {
    pub(crate) working: WorkingTime,
    pub(crate) port: AdminCorePort,
}

impl Meter {
    /// One of the figures that an administrator sees.
    async fn figure(&self, about: StatsSelector, name: &str) -> TestResult<u64> {
        let shown = self.port.snapshot().await;
        let shown = shown.map_err(|error| format!("no statistics: {error:?}"))?;
        shown.figure(about, name)
    }

    async fn batches(&self) -> TestResult<u64> {
        self.figure(StatsSelector::Storage, "storage_commit_sequence")
            .await
    }

    async fn channels(&self) -> TestResult<u64> {
        self.figure(StatsSelector::Runtime, "channels").await
    }

    pub(crate) async fn measure<T>(
        &self,
        name: &str,
        work: impl Future<Output = TestResult<(T, Duration)>>,
    ) -> TestResult<T> {
        let (working, batches, start) = (self.working.get(), self.batches().await?, Instant::now());
        let (outcome, longest) = work.await?;
        println!(
            "{name:<30} {:>8.2} s, core works {:>7.2} s, {:>6} batches, longest message {:>8.1} ms",
            start.elapsed().as_secs_f64(),
            (self.working.get() - working).as_secs_f64(),
            self.batches().await? - batches,
            longest.as_secs_f64() * 1_000.0,
        );
        Ok(outcome)
    }
}

/// The channel of a connection. So many connections share it as `ARC_MEMBERS` says.
pub(crate) fn room(number: usize) -> TestResult<String> {
    Ok(format!("#room{}", number / setting("ARC_MEMBERS", 50)?))
}

/// How many connections a measurement opens.
pub(crate) fn connections() -> TestResult<usize> {
    setting("ARC_CONNECTIONS", 10_000)
}

fn setting(name: &str, usual: usize) -> TestResult<usize> {
    match std::env::var(name) {
        Ok(number) => Ok(number.parse()?),
        Err(_) => Ok(usual),
    }
}
