//! Plays a script of commands on one network and records what its clients hear.
#![forbid(unsafe_code)]

use agenc_relay_config::RateTable;

use super::super::logins::Visitor;
use super::super::*;
use crate::test_support::{AccountClient, generous_rates};

/// Who connects where. The others are compared with a single node.
#[derive(Clone, Copy, Debug)]
pub(super) enum Seats {
    Node,
    /// Both with the coordinator of a network.
    Coordinator,
    /// Both with the same edge.
    Edge,
    AmyOnEdge,
    BobOnEdge,
}

/// Who the clients are.
pub(super) struct Cast {
    /// What they ask for before they register, in one request each.
    pub(super) capabilities: &'static [&'static str],
    /// Whether they have accounts.
    pub(super) accounts: bool,
}

impl Cast {
    /// A client that labels its lines sees where each answer ends.
    fn labels(&self) -> bool {
        !self.capabilities.is_empty()
    }
}

/// What one step of a script brought to the clients.
#[derive(Eq, PartialEq)]
pub(super) struct Exchange {
    pub(super) step: &'static str,
    pub(super) amy: Vec<String>,
    pub(super) bob: Vec<String>,
    /// Somebody else who took this step.
    pub(super) visitor: Vec<String>,
}

/// With these words a client ends its connection, without waiting for any answer.
const CLOSES: &str = "(closes)";

/// Plays `script`, whose steps are of the form `who: line`. Who is `amy`, `bob` or `eve`, a client
/// of the relay that keeps the state. Anybody else connects where amy does, sends just the lines of
/// this step, and leaves. Line breaks separate lines that are sent at once.
pub(super) async fn play(
    seats: Seats,
    cast: &'static Cast,
    script: &'static [&'static str],
) -> TestResult<Vec<Exchange>> {
    play_with(generous_rates(), seats, cast, script).await
}

/// Plays `script` where every relay has these rates.
pub(super) async fn play_with(
    rates: RateTable,
    seats: Seats,
    cast: &'static Cast,
    script: &'static [&'static str],
) -> TestResult<Vec<Exchange>> {
    let prepare = move |fixture: &mut StateCoreFixture| {
        fixture.keep_history()?;
        let buckets = fixture.context_mut()?.buckets_mut();
        buckets.reload(rates);
        Ok(())
    };
    match seats {
        Seats::Node => {
            run_single(prepare, |node| {
                let node = Place::new(node, HUB_NAME);
                perform(seats, [node.clone(), node.clone(), node], cast, script)
            })
            .await
        }
        _ => {
            run_network(prepare, async move |hub: Relay, edge: Relay| {
                let first = register_when_available(&edge.inbox, 1_000_000, "zoe", None).await?;
                first.close(&edge.closes)?;
                let hub = Place::new(hub, HUB_NAME);
                let edge = Place::new(edge, EDGE_NAME);
                let (amy, bob) = match seats {
                    Seats::Node | Seats::Coordinator => (&hub, &hub),
                    Seats::Edge => (&edge, &edge),
                    Seats::AmyOnEdge => (&edge, &hub),
                    Seats::BobOnEdge => (&hub, &edge),
                };
                let places = [amy.clone(), bob.clone(), hub.clone()];
                perform(seats, places, cast, script).await
            })
            .await
        }
    }
}

/// Runs a single node after `prepare` and hands `driver` what its clients connect to.
pub(super) async fn run_single<Driver, Output>(
    prepare: impl Fn(&mut StateCoreFixture) -> TestResult,
    driver: impl FnOnce(Relay) -> Driver,
) -> TestResult<Output>
where
    Driver: Future<Output = TestResult<Output>>,
{
    let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
    prepare(&mut fixture)?;
    let (node, run) = start_node(&mut fixture)?;
    let task = tokio::spawn(run);
    let outcome = driver(node.relay.clone()).await;
    let _stopped = node.lifecycle.request(LifecyclePhase::Stop).await;
    let exit = tokio::time::timeout(std::time::Duration::from_secs(10), task).await??;
    let output = outcome?;
    assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    Ok(output)
}

/// A relay with its name.
#[derive(Clone)]
struct Place {
    relay: Relay,
    name: &'static str,
}

impl Place {
    const fn new(relay: Relay, name: &'static str) -> Self {
        Self { relay, name }
    }
}

async fn perform(
    seats: Seats,
    [amy, bob, eve]: [Place; 3],
    cast: &'static Cast,
    script: &'static [&'static str],
) -> TestResult<Vec<Exchange>> {
    let mut stage = Stage {
        eve: Player::enter(eve, "eve", 1, &super::PLAIN).await?,
        amy: Player::enter(amy, "amy", 2, cast).await?,
        bob: Player::enter(bob, "bob", 3, cast).await?,
        steps: 0,
    };
    let mut exchanges = Vec::with_capacity(script.len());
    for step in script {
        let exchange = stage.exchange(step).await;
        exchanges.push(exchange.map_err(|error| format!("{seats:?}, {step}: {error}"))?);
    }
    Ok(exchanges)
}

struct Stage {
    amy: Player,
    bob: Player,
    /// Her topics tell when everything that a step caused has arrived.
    eve: Player,
    steps: usize,
}

impl Stage {
    async fn exchange(&mut self, step: &'static str) -> TestResult<Exchange> {
        self.steps += 1;
        let mark = format!("mark-{}", self.steps);
        let (who, lines) = step.split_once(": ").ok_or("nobody does this")?;
        let mut visitor = Vec::new();
        match who {
            "amy" => self.amy.act(lines, &mark).await?,
            "bob" => self.bob.act(lines, &mark).await?,
            "eve" => self.eve.act(lines, &mark).await?,
            nickname => visitor = self.visit(nickname, lines, &mark).await?,
        }
        for (nickname, player) in [("amy", &self.amy), ("bob", &self.bob)] {
            if !player.is_there {
                self.eve.sees_leaving(nickname).await?;
            }
        }
        let topic = format!("TOPIC #marks :{mark}");
        self.eve.client.line(&topic).await?;
        Ok(Exchange {
            step,
            amy: self.amy.heard(&topic, &mark).await?,
            bob: self.bob.heard(&topic, &mark).await?,
            visitor,
        })
    }

    /// Somebody connects, sends the lines and leaves. The result is what they hear.
    async fn visit(&self, nickname: &str, lines: &str, mark: &str) -> TestResult<Vec<String>> {
        let number = 100 + u64::try_from(self.steps)?;
        let mut visitor = Player::arrive(self.amy.place.clone(), number).await?;
        visitor.act(lines, mark).await?;
        let heard = visitor.news(mark);
        if visitor.is_there {
            visitor.leave()?;
        }
        if lines.contains("JOIN #marks") {
            self.eve.sees_leaving(nickname).await?;
        }
        Ok(heard)
    }
}

/// A client and the number of its lines that belong to earlier steps.
struct Player {
    client: Client,
    place: Place,
    labels: bool,
    read: usize,
    is_there: bool,
}

impl Player {
    /// Connects somebody who has not said anything yet.
    async fn arrive(place: Place, number: u64) -> TestResult<Self> {
        Ok(Self {
            client: Client::open(place.relay.inbox.clone(), number).await?,
            place,
            labels: false,
            read: 0,
            is_there: true,
        })
    }

    async fn enter(
        place: Place,
        nickname: &str,
        number: u64,
        cast: &'static Cast,
    ) -> TestResult<Self> {
        let mut player = if cast.accounts {
            let inbox = place.relay.inbox.clone();
            let mut visitor = Visitor::connect(inbox, number).await?;
            let accounts = AccountClient::new(NETWORK)?;
            visitor.create_account(&accounts, nickname).await?;
            Self {
                client: visitor.client,
                place,
                labels: false,
                read: 0,
                is_there: true,
            }
        } else {
            Self::arrive(place, number).await?
        };
        player.labels = cast.labels();
        let client = &mut player.client;
        client.line("CAP LS 302").await?;
        for capabilities in cast.capabilities {
            client.line(&format!("CAP REQ :{capabilities}")).await?;
            client.wait_for(&format!(" ACK :{capabilities}")).await?;
        }
        client.line(&format!("NICK {nickname}")).await?;
        client.line("USER someone 0 * :Some One").await?;
        client.line("CAP END").await?;
        client.wait_for(&format!(" 001 {nickname} ")).await?;
        client.line("JOIN #marks").await?;
        client.wait_for(&format!(" 366 {nickname} #marks ")).await?;
        Ok(player)
    }

    /// Ends the connection. What still comes does not reach the client.
    fn leave(&mut self) -> TestResult {
        self.client.close(&self.place.relay.closes)?;
        self.is_there = false;
        Ok(())
    }

    /// Sends the lines and waits until they are answered or the connection is over.
    async fn act(&mut self, lines: &str, mark: &str) -> TestResult {
        if !self.is_there {
            return Err("this client is gone".into());
        }
        for line in lines.split('\n') {
            if line == CLOSES {
                return self.leave();
            }
            let line = if self.labels {
                labelled(line, mark)
            } else {
                line.to_owned()
            };
            self.client.line(&line).await?;
        }
        // The answer to this one comes after the others.
        self.client.line(&format!("PING {mark}")).await?;
        let sink = &self.client.sink;
        let ends = |line: &String| {
            line.contains(" PONG ") && line.contains(mark) || line.contains(" 263 amy PING ")
        };
        let is_closed = wait_until(|| match sink.closed() {
            Some(_) => Some(true),
            None => sink.lines().iter().any(ends).then_some(false),
        });
        if !is_closed.await.ok_or("a command was not answered")? {
            return Ok(());
        }
        let has_reason = |line: &String| line.contains(" ERROR :");
        if !sink.lines().last().is_some_and(has_reason) {
            return Err("the connection was closed without a word".into());
        }
        self.leave()
    }

    /// Waits until the client has a line of which this is true.
    async fn wait_for(&self, is_it: impl Fn(&str) -> bool) -> TestResult {
        let sink = &self.client.sink;
        let is_there = || sink.lines().iter().any(|line| is_it(line)).then_some(());
        let arrived = wait_until(is_there).await;
        arrived.ok_or_else(|| "the events of the step did not arrive".into())
    }

    async fn sees_leaving(&self, nickname: &str) -> TestResult {
        let source = format!(":{nickname}!");
        self.wait_for(|line| line.starts_with(&source) && line.contains(" QUIT "))
            .await
    }

    /// What the client heard in a step, which is over when it hears the `topic`.
    async fn heard(&mut self, topic: &str, mark: &str) -> TestResult<Vec<String>> {
        if self.is_there {
            self.wait_for(|line| line.contains(topic)).await?;
        }
        Ok(self.news(mark))
    }

    /// The lines that the client has not looked at yet, without what is different every time.
    fn news(&mut self, mark: &str) -> Vec<String> {
        let lines = self.client.sink.lines();
        let news = lines.iter().skip(self.read);
        self.read = lines.len();
        let mut heard: Vec<String> = news
            .filter(|line| !line.contains(mark) || line.contains(&format!("label={mark}")))
            .map(|line| super::masks::masked(line, self.place.name))
            .collect();
        heard = super::masks::settled(heard);
        if let Some(reason) = self.client.sink.closed() {
            heard.push(format!("(closed: {reason:?})"));
        }
        heard
    }
}

/// The line with a label among its tags.
fn labelled(line: &str, label: &str) -> String {
    match line.strip_prefix('@') {
        Some(line) => format!("@label={label};{line}"),
        None => format!("@label={label} {line}"),
    }
}
