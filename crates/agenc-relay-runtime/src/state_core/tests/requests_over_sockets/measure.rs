//! How fast objects travel, and how long a line of the chat takes beside them.
//!
//! The clients run in the same process as the relay. A `PING` stands for the chat: its time goes
//! from the moment when the client sends it until the client has read the answer.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use super::*;

/// How long each measurement takes.
const TIME: Duration = Duration::from_secs(10);
/// How often each client sends a `PING`.
const PING_PAUSE: Duration = Duration::from_millis(20);
/// How many requests a client has under way.
const UNANSWERED: usize = 3;
/// How many of the largest requests a client may send before the relay reads more slowly.
const REQUESTS_AT_ONCE: usize = 2;

/// What a client does besides sending `PING`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Traffic {
    Nothing,
    Downloads,
    /// The client reads only a megabyte per second.
    SlowDownloads,
    Uploads,
}

impl Traffic {
    /// The request that the client sends again and again.
    fn request(self) -> Vec<u8> {
        match self {
            Self::Nothing => Vec::new(),
            Self::Downloads | Self::SlowDownloads => vec![DOWNLOAD],
            Self::Uploads => vec![UPLOAD; MAX_OBJECT_BYTES],
        }
    }
}

/// What one client saw, counted from its start.
#[derive(Default)]
struct Seen {
    /// When each answer was complete.
    answers: Vec<Duration>,
    /// How long each `PING` took.
    pings: Vec<Duration>,
}

/// The sending half of a client.
struct Sender {
    writing: ClientWriter,
    started: Instant,
    next_ping: Instant,
}

impl Sender {
    async fn ping_if_due(&mut self) -> ClientResult {
        let now = Instant::now();
        if self.next_ping > now {
            return Ok(());
        }
        self.next_ping = now + PING_PAUSE;
        let sent_at = self.started.elapsed().as_nanos();
        self.writing.line(&format!("PING :{sent_at}")).await
    }

    /// Sends `request` whenever `may_ask` has a permit.
    async fn send(mut self, request: Arc<[u8]>, may_ask: &Semaphore) -> ClientResult {
        for number in 1.. {
            loop {
                self.ping_if_due().await?;
                let permit = tokio::time::timeout_at(self.next_ping.into(), may_ask.acquire());
                if let Ok(permit) = permit.await {
                    permit?.forget();
                    break;
                }
            }
            for line in Outgoing::new(Kind::Client, number, Arc::clone(&request))? {
                self.ping_if_due().await?;
                self.writing.line(&format!("CONV {line}")).await?;
            }
        }
        Ok(())
    }
}

/// Notes everything that a client reads.
async fn read(
    mut reading: ClientReader,
    is_slow: bool,
    started: Instant,
    seen: &mut Seen,
    may_ask: &Semaphore,
) -> ClientResult {
    let mut line = String::new();
    let mut bytes = 0;
    while reading.0.read_line(&mut line).await? != 0 {
        bytes += u64::try_from(line.len())?;
        if is_slow {
            tokio::time::sleep_until((started + Duration::from_micros(bytes)).into()).await;
        }
        if let Some((_, sent_at)) = line.trim_end().split_once(" PONG :") {
            let sent_at = Duration::from_nanos(sent_at.parse()?);
            seen.pings.push(started.elapsed().saturating_sub(sent_at));
        } else if ends_object(&line)? {
            seen.answers.push(started.elapsed());
            may_ask.add_permits(1);
        }
        line.clear();
    }
    Err("the relay has ended the connection".into())
}

/// Whether this is the last line of an object.
fn ends_object(line: &str) -> ClientResult<bool> {
    let mut words = line.split(' ').skip(3);
    let mut number = || {
        words
            .next()
            .ok_or("this is no object")
            .map(str::parse::<usize>)
    };
    let (total, offset) = (number()??, number()??);
    Ok(total - offset <= 6_144)
}

async fn client(relay: Relay, traffic: Traffic) -> ClientResult<Seen> {
    let (reading, writing) = relay.connect().await?;
    let started = Instant::now();
    let sender = Sender {
        writing,
        started,
        next_ping: started,
    };
    let request = traffic.request();
    let may_ask = Semaphore::new(if request.is_empty() { 0 } else { UNANSWERED });
    let is_slow = traffic == Traffic::SlowDownloads;
    let mut seen = Seen::default();
    let ended = tokio::time::timeout(TIME, async {
        tokio::try_join!(
            sender.send(request.into(), &may_ask),
            read(reading, is_slow, started, &mut seen, &may_ask),
        )
    });
    // It goes on until the time is over.
    match ended.await {
        Ok(ended) => Err(ended.err().unwrap_or_else(|| "nothing more to do".into())),
        Err(_) => Ok(seen),
    }
}

/// The median, the 99th percentile and the maximum in milliseconds.
fn summary(mut times: Vec<Duration>) -> String {
    times.sort_unstable();
    let at = |share: usize| {
        let index = (times.len() * share / 100).min(times.len().saturating_sub(1));
        times.get(index).map_or(f64::NAN, Duration::as_secs_f64) * 1_000.0
    };
    format!(
        "{:.2} / {:.2} / {:.2} ms ({} times)",
        at(50),
        at(99),
        at(100),
        times.len()
    )
}

fn megabytes_per_second(objects: usize, time: Duration) -> f64 {
    let kilobytes = u32::try_from(objects * MAX_OBJECT_BYTES / 1_000);
    kilobytes.map_or(f64::NAN, f64::from) / 1e3 / time.as_secs_f64()
}

async fn measure(relay: Relay, traffic: Traffic, count: usize) -> ClientResult {
    let most_memory = Arc::new(AtomicU64::new(0));
    let watching = tokio::spawn({
        let (relay, most_memory) = (relay.clone(), Arc::clone(&most_memory));
        async move {
            loop {
                most_memory.fetch_max(relay.budget.charged(), Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    });
    let quiet = tokio::spawn(client(relay.clone(), Traffic::Nothing));
    let clients = (0..count).map(|_| client(relay.clone(), traffic));
    let seen = all(clients).await?;
    let quiet = quiet.await??;
    watching.abort();

    println!("{count} clients, {traffic:?}, for {TIME:?}");
    println!("  PING of a quiet client: {}", summary(quiet.pings));
    if traffic != Traffic::Nothing {
        let pings = seen.iter().flat_map(|seen| seen.pings.clone()).collect();
        println!("  PING of the same clients: {}", summary(pings));
        let answers: usize = seen.iter().map(|seen| seen.answers.len()).sum();
        println!(
            "  {answers} objects, {:.2} MB/s together",
            megabytes_per_second(answers, TIME)
        );
    }
    if traffic == Traffic::Uploads {
        let first = seen
            .iter()
            .filter_map(|seen| seen.answers.get(REQUESTS_AT_ONCE - 1));
        let slowest = first.max().copied().unwrap_or(TIME);
        println!(
            "  the first {REQUESTS_AT_ONCE} of each within {slowest:?}, {:.2} MB/s together",
            megabytes_per_second(count * REQUESTS_AT_ONCE, slowest)
        );
    }
    let memory = most_memory.load(Ordering::Relaxed) - relay.idle_bytes;
    println!(
        "  at most {} bytes of memory for each connection",
        memory / u64::try_from(count + 1)?
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "prints a table; needs a release build and takes a while"]
async fn measure_objects_and_the_chat_beside_them() -> TestResult {
    for (traffic, count) in [
        (Traffic::Nothing, 1),
        (Traffic::Downloads, 1),
        (Traffic::Downloads, 200),
        (Traffic::SlowDownloads, 1),
        (Traffic::SlowDownloads, 200),
        (Traffic::Uploads, 1),
        (Traffic::Uploads, 200),
    ] {
        with_relay(|relay| measure(relay, traffic, count)).await?;
    }
    Ok(())
}
