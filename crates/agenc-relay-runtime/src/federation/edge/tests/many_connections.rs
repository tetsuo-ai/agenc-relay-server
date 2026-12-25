//! What very many clients of one edge cost the edge and its coordinator: registered, declared
//! again after a lost link, and ended when the link stays away.

use std::time::{Duration, Instant};

use agenc_relay_types::ORIGIN_DISCONNECT_GRACE_SECONDS;

use super::talk::{Meter, Others, connections, room, stay};
use super::*;
use crate::test_support::{OutboxLimits, SteppedClock, WorkingTime};

/// A real coordinator and a real edge with a link that a test cuts and opens again.
pub(super) struct Pair {
    pub(super) hub: Node,
    pub(super) edge: Node,
    links: u64,
    pumps: Option<(tokio::task::JoinHandle<()>, LinkId, LinkId)>,
}

impl Pair {
    pub(super) const fn new(hub: Node, edge: Node) -> Self {
        Self {
            hub,
            edge,
            links: 0,
            pumps: None,
        }
    }

    pub(super) async fn connect(&mut self) -> TestResult {
        let (to_edge, to_edge_queue) = link_queue(16 << 20);
        let (to_hub, to_hub_queue) = link_queue(16 << 20);
        let hub_link = LinkId::new(self.links + 1);
        let edge_link = LinkId::new(self.links + 2);
        self.links += 2;
        establish(
            &self.hub,
            hub_link,
            (EDGE, EDGE_INCARNATION),
            RecoveryEpoch::from_bytes([0; 16]),
            to_edge,
        )
        .await?;
        establish(
            &self.edge,
            edge_link,
            (HUB, HUB_INCARNATION),
            HUB_EPOCH,
            to_hub,
        )
        .await?;
        let (edge, hub) = (self.edge.federation.clone(), self.hub.federation.clone());
        let pumps = tokio::spawn(async move {
            tokio::join!(
                pump(to_edge_queue, HUB_NAME, edge, edge_link, HUB),
                pump(to_hub_queue, EDGE_NAME, hub, hub_link, EDGE),
            );
        });
        self.pumps = Some((pumps, hub_link, edge_link));
        Ok(())
    }

    /// Ends the link; both sides are told.
    pub(super) async fn cut(&mut self) -> TestResult {
        let (pumps, hub_link, edge_link) = self.pumps.take().ok_or("no link")?;
        pumps.abort();
        let _aborted = pumps.await;
        for (node, link, peer) in [(&self.hub, hub_link, EDGE), (&self.edge, edge_link, HUB)] {
            let event = LinkEvent::Closed;
            tell(node, link, peer, event).await?;
        }
        Ok(())
    }
}

async fn establish(
    node: &Node,
    link: LinkId,
    (peer, peer_incarnation): (ServerId, ServerIncarnation),
    peer_recovery_epoch: RecoveryEpoch,
    handle: LinkHandle,
) -> TestResult {
    let session = LinkSession {
        link,
        peer,
        peer_incarnation,
        peer_recovery_epoch,
    };
    tell(node, link, peer, LinkEvent::Established { session, handle }).await
}

async fn tell(node: &Node, link: LinkId, peer: ServerId, event: LinkEvent) -> TestResult {
    let message = FederationInbound {
        link,
        peer,
        event,
        charge: None,
    };
    let sent = node.federation.send(message).await;
    Ok(sent.map_err(|_| "the relay is gone")?)
}

/// So many clients come at the same time.
const CROWD: usize = 500;
/// How long one of them waits. The relays may have a slow disk, and all want something at once.
const LONG_PATIENCE: Duration = Duration::from_secs(1_200);

/// Clients come crowd by crowd. Each registers and joins its channel.
async fn arrive(
    inbox: &mpsc::Sender<StateCoreMessage>,
    clients: &mut Vec<Client>,
    connections: usize,
) -> TestResult {
    let mut seen = Instant::now();
    while clients.len() < connections {
        let here = clients.len();
        for number in here..connections.min(here + CROWD) {
            let generation = 10_000 + u64::try_from(number)?;
            let mut client = Client::open(inbox.clone(), generation).await?;
            client.line(&format!("NICK user{number}")).await?;
            client.line(&format!("USER user{number} 0 * :Name")).await?;
            clients.push(client);
        }
        for number in here..clients.len() {
            let welcome = format!(" 001 user{number} ");
            let client = hear(clients, number, &welcome, &mut seen).await?;
            client.line(&format!("JOIN {}", room(number)?)).await?;
        }
        for number in here..clients.len() {
            hear(clients, number, " 366 ", &mut seen).await?;
        }
    }
    Ok(())
}

/// Waits until one of the clients has heard `needle`. Meanwhile all of them stay.
async fn hear<'a>(
    clients: &'a mut [Client],
    number: usize,
    needle: &str,
    seen: &mut Instant,
) -> TestResult<&'a mut Client> {
    let start = Instant::now();
    loop {
        let client = clients.get(number).ok_or("a client")?;
        if client.sink.has_line(needle) {
            break;
        }
        if client.sink.closed().is_some() || start.elapsed() > LONG_PATIENCE {
            return Err(client.never_heard(needle));
        }
        stay(seen, clients.iter_mut()).await?;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    clients.get_mut(number).ok_or_else(|| "a client".into())
}

/// One client after the other asks for something that only the coordinator can do, until it is
/// done.
async fn served_again(clients: &mut [Client]) -> TestResult {
    for client in clients {
        let before = client.sink.lines().len();
        client.line("AWAY :back soon").await?;
        let answer = wait_until(|| client.sink.lines().get(before).cloned()).await;
        let answer = answer.ok_or_else(|| client.never_heard("an answer"))?;
        if answer.contains(" 306 ") {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    Err("the edge does not serve its clients again".into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement: run it alone, with a release build"]
async fn the_cost_of_very_many_connections_of_a_real_edge() -> TestResult {
    let connections = connections()?;
    let clock = SteppedClock::start();
    let mut hub = StateCoreFixture::with_federation_outbox(
        varied_entropy(),
        vec![edge_identity()],
        OutboxLimits::USUAL,
    )?;
    let mut edge = StateCoreFixture::with_edge(varied_entropy(), hub_identity())?;
    let mut meters = Vec::new();
    let mut nodes = Vec::new();
    let mut tasks = Vec::new();
    for fixture in [&mut hub, &mut edge] {
        fixture.context_mut()?.use_clock_for_test(&clock)?;
        fixture.context_mut()?.use_system_entropy_for_test();
        let port = fixture.install_admin_port()?;
        let (node, run) = start_node(fixture)?;
        let working = WorkingTime::default();
        tasks.push(tokio::spawn(working.of(run)));
        meters.push(Meter { working, port });
        nodes.push(node);
    }
    let edge_node = nodes.pop().ok_or("the edge")?;
    let hub_node = nodes.pop().ok_or("the hub")?;
    let [hub_meter, edge_meter] = meters.as_slice() else {
        return Err("two meters".into());
    };
    let mut others = Others::new(&hub_node.relay.inbox).await?;
    let mut pair = Pair::new(hub_node, edge_node);
    pair.connect().await?;
    println!("{connections} connections of a real edge");
    let mut eve = register_when_available(&pair.edge.relay.inbox, 1, "eve", None).await?;
    eve.line("JOIN #talk").await?;
    eve.wait_for(" 366 ").await?;
    let mut clients = vec![eve];

    let inbox = pair.edge.relay.inbox.clone();
    let opening = arrive(&inbox, &mut clients, connections);
    let work = Box::pin(others.talk_during(opening));
    measure_both(hub_meter, edge_meter, "opened", work).await?;

    let eve = clients.first().ok_or("eve")?;
    let work = async {
        let mut longest = Duration::ZERO;
        for _ in 0..200 {
            longest = longest.max(others.say().await?);
        }
        eve.wait_for(&others.last_words()).await?;
        Ok(((), longest))
    };
    measure_both(hub_meter, edge_meter, "200 messages", work).await?;

    pair.cut().await?;
    let again = async {
        pair.connect().await?;
        served_again(&mut clients).await
    };
    let work = Box::pin(others.talk_during(again));
    measure_both(hub_meter, edge_meter, "declared again", work).await?;

    pair.cut().await?;
    others.say().await?;
    clock.step(ORIGIN_DISCONNECT_GRACE_SECONDS + 1);
    let work = async { Ok(((), others.talk_until_alone(hub_meter).await?)) };
    measure_both(hub_meter, edge_meter, "ended after the grace", work).await?;
    let work = async { Ok(((), others.talk_until_quiet(hub_meter).await?)) };
    measure_both(hub_meter, edge_meter, "old rows deleted", work).await?;

    for node in [&pair.edge, &pair.hub] {
        let _stopped = node.lifecycle.request(LifecyclePhase::Stop).await;
    }
    for task in tasks {
        let exit = task.await?;
        assert!(matches!(exit, StateCoreExit::Stopped), "{exit:?}");
    }
    Ok(())
}

/// Prints what one step has cost the coordinator and the edge.
async fn measure_both<T>(
    hub: &Meter,
    edge: &Meter,
    name: &str,
    work: impl Future<Output = TestResult<(T, Duration)>>,
) -> TestResult<T> {
    let inner = async {
        let (outcome, longest) = work.await?;
        Ok(((outcome, longest), longest))
    };
    let (outcome, _) = edge
        .measure(&format!("  {name}, edge"), async {
            let outcome = hub.measure(&format!("  {name}, hub"), inner).await?;
            let longest = outcome.1;
            Ok((outcome, longest))
        })
        .await?;
    Ok(outcome)
}
