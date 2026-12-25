//! A link can end before any of its lines has arrived. The next one works.
#![forbid(unsafe_code)]

use super::*;

/// How many lines a link carries in each direction.
#[derive(Clone, Copy, Debug)]
struct Lines {
    to_hub: usize,
    to_edge: usize,
}

const ALL: usize = usize::MAX;

/// Passes on the first lines of a queue. The next one is lost, and the queue ends.
fn first_lines(mut queue: LinkQueue, lines: usize) -> LinkQueue {
    let (handle, passed) = link_queue(1 << 20);
    tokio::spawn(async move {
        for _ in 0..lines {
            let Some(line) = queue.recv().await else {
                return;
            };
            if handle.try_send(line).is_err() {
                return;
            }
        }
        let _lost = queue.recv().await;
    });
    passed
}

/// Links the relays until the link has carried these lines or one of the relays ends it. Returns
/// the reason that the relay has given.
async fn link(
    hub: &Node,
    edge: &Node,
    number: u64,
    lines: Lines,
) -> TestResult<Option<LinkCloseReason>> {
    let link = LinkId::new(number);
    let (to_edge, from_hub) = link_queue(1 << 20);
    let (to_hub, from_edge) = link_queue(1 << 20);
    let no_epoch = RecoveryEpoch::from_bytes([0; 16]);
    for (node, handle, peer, peer_incarnation, peer_recovery_epoch) in [
        (hub, to_edge, EDGE, EDGE_INCARNATION, no_epoch),
        (edge, to_hub, HUB, HUB_INCARNATION, HUB_EPOCH),
    ] {
        let session = LinkSession {
            link,
            peer,
            peer_incarnation,
            peer_recovery_epoch,
        };
        tell(node, link, peer, LinkEvent::Established { session, handle }).await?;
    }
    let (hub_ends, edge_ends) = (from_hub.ended(), from_edge.ended());
    let (hub_inbox, edge_inbox) = (hub.federation.clone(), edge.federation.clone());
    let reason = tokio::select! {
        reason = hub_ends => Some(reason),
        reason = edge_ends => Some(reason),
        () = pump(first_lines(from_hub, lines.to_edge), HUB_NAME, edge_inbox, link, HUB) => None,
        () = pump(first_lines(from_edge, lines.to_hub), EDGE_NAME, hub_inbox, link, EDGE) => None,
    };
    tell(hub, link, EDGE, LinkEvent::Closed).await?;
    tell(edge, link, HUB, LinkEvent::Closed).await?;
    Ok(reason)
}

async fn tell(node: &Node, link: LinkId, peer: ServerId, event: LinkEvent) -> TestResult {
    let message = FederationInbound {
        link,
        peer,
        event,
        charge: None,
    };
    let told = node.federation.send(message).await;
    told.map_err(|_| "the relay has stopped".into())
}

fn seen(seed: u8, nickname: &str) -> TestResult<SessionEventView> {
    let id = SessionId::from_bytes([seed; 16]);
    let record = session_record(id, UserId::from_bytes([seed; 16]), nickname, 1, seed)?;
    Ok(SessionEventView {
        source: record.source_view(),
        home_projection: Some(record),
        channels: Vec::new(),
    })
}

/// The coordinator would send the event that did not fit again over each link, so the edge asks for
/// a new copy. The next event finds everything in order.
#[tokio::test]
async fn an_edge_gets_a_new_copy_if_an_event_does_not_fit_the_old_one() -> TestResult {
    let alice = ProjectedEvent::SessionVisible(seen(51, "alice")?);
    let bob = ProjectedEvent::SessionVisible(seen(52, "bob")?);
    let contradiction = ProjectedEvent::AccountLabelChanged(SessionEventView {
        channels: vec![ChannelInstanceId::from_bytes([9; 16])],
        ..seen(51, "alice")?
    });
    let played = run_edge(|federation, inbox| async move {
        let _runs = inbox;
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        hub.event(&alice).await?;
        assert_eq!(hub.generation, 2, "the first copy");

        hub.send_event(&contradiction).await?;
        hub.next_link().await?;
        assert_eq!(hub.generation, 3, "another copy");
        hub.event(&bob).await?;

        hub.send_event_object(b"unreadable").await?;
        hub.next_link().await?;
        assert_eq!(hub.generation, 4, "another copy");
        hub.event(&bob).await.map(drop)
    });
    Box::pin(played).await
}

/// An event that comes at the wrong time says nothing about the copy.
#[tokio::test]
async fn an_edge_keeps_its_copy_if_an_event_comes_too_early() -> TestResult {
    let alice = ProjectedEvent::SessionVisible(seen(51, "alice")?);
    let bob = ProjectedEvent::SessionVisible(seen(52, "bob")?);
    let played = run_edge(|federation, inbox| async move {
        let _runs = inbox;
        let mut hub = Hub::new(federation);
        hub.establish().await?;
        hub.synchronize().await?;
        hub.event(&alice).await?;
        assert_eq!(hub.generation, 2, "the first copy");

        hub.send(LinkEvent::Closed).await?;
        (hub.handle, hub.queue) = link_queue(1 << 20);
        hub.establish().await?;
        let early = hub.send_event(&bob).await?;
        hub.next_sequence = early;
        hub.next_link().await?;
        assert_eq!(hub.generation, 2, "the copy that it had");
        hub.event(&bob).await.map(drop)
    });
    Box::pin(played).await
}

/// The coordinator answers a new edge with a snapshot, that it is active and that the edge is
/// ready: five lines. The edge asks, says that it has the snapshot, and declares its connections:
/// four lines.
#[tokio::test]
async fn an_edge_comes_back_whichever_line_its_last_link_has_lost() -> TestResult {
    let to_edge = (0..5).map(|to_edge| Lines {
        to_hub: ALL,
        to_edge,
    });
    let to_hub = (0..4).map(|to_hub| Lines {
        to_hub,
        to_edge: ALL,
    });
    for first in to_edge.chain(to_hub) {
        let played = async |hub: &Node, edge: &Node| {
            let ended = tokio::time::timeout(PATIENCE, link(hub, edge, 1, first)).await??;
            assert_eq!(ended, None, "{first:?}");
            let all = Lines {
                to_hub: ALL,
                to_edge: ALL,
            };
            tokio::select! {
                ended = link(hub, edge, 2, all) => {
                    Err(format!("{first:?}: the next link has ended: {ended:?}").into())
                }
                client = register_when_available(&edge.relay.inbox, 1, "sam", None) => {
                    client.map(drop)
                }
            }
        };
        run_relays(|_| Ok(()), played).await?;
    }
    Ok(())
}
