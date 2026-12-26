//! A link between two relays that have made sure of each other: what it carries and why it ends.
//! The clock is the one of the tests, so the waits take no time.

use std::sync::Arc;
use std::time::Duration;

use agenc_relay_federation_wire::{
    AssemblyError, EventDescriptor, FederationFrame, FederationFrameKind, FederationHash32,
    federation_object_id, split_fragments,
};
use agenc_relay_runtime::cancel::CancellationToken;
use agenc_relay_runtime::federation::link::{
    CONTROL_FRAME_CHARGE_BYTES, FrameReader, INGRESS_STALL_BUDGET, LinkContext, LinkHandle,
    SendRefusal, ingress_budget, link_queue, run_link, write_line,
};
use agenc_relay_runtime::federation::{
    FederationInbound, LinkCloseReason, LinkEvent, LinkId, ObjectCarrier, Violation,
};
use agenc_relay_transport::CLOSE_NOTIFY_GRACE;
use agenc_relay_types::{
    EventId, FEDERATION_KEEPALIVE_IDLE_SECONDS, FEDERATION_KEEPALIVE_TIMEOUT_SECONDS, ServerId,
    ServerIncarnation,
};
use tokio::io::{DuplexStream, duplex};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::support::{COORDINATOR, COORDINATOR_NAME, Counter, EDGE, EDGE_NAME, TestResult};

const PIPE_BYTES: usize = 1 << 16;
const QUEUE_BYTES: u64 = 1 << 20;

/// One end of a running link.
struct End {
    handle: LinkHandle,
    inbound: mpsc::Receiver<FederationInbound>,
    budget: Arc<Semaphore>,
    token: CancellationToken,
    task: JoinHandle<LinkCloseReason>,
}

impl End {
    async fn next(&mut self) -> TestResult<FederationInbound> {
        Ok(self.inbound.recv().await.ok_or("the link has ended")?)
    }

    async fn ended(self) -> TestResult<LinkCloseReason> {
        Ok(self.task.await?)
    }
}

/// Runs the end of this relay. Its queue holds this many items from the peer.
fn run(
    stream: DuplexStream,
    (local, local_name): (ServerId, &str),
    (peer, peer_name): (ServerId, &str),
    items: usize,
) -> TestResult<End> {
    let (reader, writer) = FrameReader::new(stream, peer_name)?.split();
    let (handle, queue) = link_queue(QUEUE_BYTES);
    let (sender, inbound) = mpsc::channel(items);
    let budget = ingress_budget();
    let token = CancellationToken::root();
    let context = LinkContext {
        link: LinkId::new(1),
        peer,
        local,
        local_name: local_name.to_owned(),
        inbound: sender,
        budget: Arc::clone(&budget),
        objects: None,
        token: token.clone(),
    };
    let task = tokio::spawn(async move {
        let mut numbers = Counter(0);
        run_link(reader, writer, queue, context, &mut numbers).await
    });
    Ok(End {
        handle,
        inbound,
        budget,
        token,
        task,
    })
}

/// The ends of a link at the coordinator and at the edge.
fn link() -> TestResult<(End, End)> {
    let (at_coordinator, at_edge) = duplex(PIPE_BYTES);
    let (coordinator, edge) = ((COORDINATOR, COORDINATOR_NAME), (EDGE, EDGE_NAME));
    Ok((
        run(at_coordinator, coordinator, edge, 16)?,
        run(at_edge, edge, coordinator, 16)?,
    ))
}

/// The coordinator's end of a link whose other end is in the hands of the test.
fn link_to_test(items: usize) -> TestResult<(End, FrameReader<DuplexStream>)> {
    let (at_coordinator, at_test) = duplex(PIPE_BYTES);
    let local = (COORDINATOR, COORDINATOR_NAME);
    let coordinator = run(at_coordinator, local, (EDGE, EDGE_NAME), items)?;
    Ok((coordinator, FrameReader::new(at_test, COORDINATOR_NAME)?))
}

async fn write(peer: &mut FrameReader<DuplexStream>, frame: &FederationFrame) -> TestResult {
    write_line(peer.stream_mut(), &frame.render(EDGE_NAME)?)
        .await
        .map_err(|_| "the link has ended")?;
    Ok(())
}

const fn acknowledgement(delivery_sequence: u64) -> FederationFrame {
    FederationFrame::Ack {
        coordinator_server_id: COORDINATOR,
        delivery_sequence,
        event_id: EventId::from_bytes([1; 16]),
    }
}

/// The frames of an event for the edge, whose object has this name and consists of these bytes.
fn event(
    object_id: FederationHash32,
    bytes: &[u8],
) -> TestResult<(EventDescriptor, Vec<FederationFrame>)> {
    let descriptor = EventDescriptor {
        target_server_id: EDGE,
        delivery_sequence: 1,
        event_id: EventId::from_bytes([1; 16]),
        object_id,
    };
    let frames = split_fragments(object_id, bytes)?
        .into_iter()
        .map(|fragment| FederationFrame::Event {
            descriptor,
            fragment,
        })
        .collect();
    Ok((descriptor, frames))
}

#[tokio::test(start_paused = true)]
async fn frames_and_whole_objects_arrive_and_count_until_they_are_taken() -> TestResult {
    let (coordinator, mut edge) = link()?;
    let whole_budget = edge.budget.available_permits();

    let bytes: Vec<u8> = (0..160_000_u32)
        .map(|number| number.to_le_bytes()[0])
        .collect();
    let (descriptor, frames) = event(federation_object_id(&bytes), &bytes)?;
    assert!(frames.len() > 1);
    for frame in frames {
        coordinator
            .handle
            .try_send(frame.render(COORDINATOR_NAME)?)?;
    }
    let received = edge.next().await?;
    let LinkEvent::Object { carrier, object } = &received.event else {
        return Err("this is not an object".into());
    };
    assert_eq!(*carrier, ObjectCarrier::Event(descriptor));
    assert!(object.as_slice() == bytes);
    assert_eq!(edge.budget.available_permits(), whole_budget - bytes.len());
    drop(received);
    assert_eq!(edge.budget.available_permits(), whole_budget);
    assert_eq!(coordinator.handle.queued_bytes(), 0);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_frame_without_an_object_counts_as_a_kilobyte() -> TestResult {
    let (mut coordinator, edge) = link()?;
    edge.handle
        .try_send(acknowledgement(7).render(EDGE_NAME)?)?;
    let received = coordinator.next().await?;
    assert_eq!((received.link, received.peer), (LinkId::new(1), EDGE));
    assert!(matches!(
        received.event,
        LinkEvent::Frame(FederationFrame::Ack {
            delivery_sequence: 7,
            ..
        })
    ));
    let charge = received.charge.as_ref().map(|charge| charge.bytes());
    assert_eq!(charge, Some(CONTROL_FRAME_CHARGE_BYTES));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_quiet_link_stays_open_as_long_as_the_peer_answers() -> TestResult {
    let (coordinator, edge) = link()?;
    let idle = Duration::from_secs(FEDERATION_KEEPALIVE_IDLE_SECONDS);
    tokio::time::sleep(100 * idle).await;
    assert!(!coordinator.task.is_finished() && !edge.task.is_finished());

    let (coordinator, mut silent) = link_to_test(16)?;
    let started = Instant::now();
    let asked = silent.next_frame().await;
    assert!(matches!(asked, Ok(FederationFrame::Ping { .. })));
    assert_eq!(
        coordinator.ended().await?,
        LinkCloseReason::KeepaliveTimeout
    );
    assert_eq!(
        started.elapsed(),
        idle + Duration::from_secs(FEDERATION_KEEPALIVE_TIMEOUT_SECONDS)
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn frames_that_have_no_place_on_a_link_end_it() -> TestResult {
    let unasked = FederationFrame::Pong {
        peer_server_id: COORDINATOR,
        nonce: [1; 32],
    };
    let late = FederationFrame::Ready {
        peer_server_id: COORDINATOR,
        hello_nonce: [1; 32],
    };
    let astray = FederationFrame::Ping {
        peer_server_id: EDGE,
        nonce: [1; 32],
    };
    for (frame, reason) in [
        (
            unasked,
            LinkCloseReason::Protocol(FederationFrameKind::Pong),
        ),
        (late, LinkCloseReason::Protocol(FederationFrameKind::Ready)),
        (astray, LinkCloseReason::Violation(Violation::Misaddressed)),
    ] {
        let (coordinator, mut peer) = link_to_test(16)?;
        write(&mut peer, &frame).await?;
        assert_eq!(coordinator.ended().await?, reason);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn an_object_that_is_wrong_or_never_whole_ends_the_link() -> TestResult {
    let (_, wrong) = event(federation_object_id(b"another"), b"object")?;
    let bytes = [1; 40_000];
    let (_, mut part) = event(federation_object_id(&bytes), &bytes)?;
    part.truncate(1);
    for (frames, reason) in [
        (wrong, AssemblyError::ObjectIdMismatch),
        (part, AssemblyError::Timeout),
    ] {
        let (coordinator, edge) = link()?;
        for frame in frames {
            coordinator
                .handle
                .try_send(frame.render(COORDINATOR_NAME)?)?;
        }
        assert_eq!(edge.ended().await?, LinkCloseReason::Assembly(reason));
        assert_eq!(coordinator.ended().await?, LinkCloseReason::PeerClosed);
    }
    Ok(())
}

/// The state owner is busy, and the rest of an object waits in the connection.
#[tokio::test(start_paused = true)]
async fn the_time_in_which_this_relay_does_not_read_does_not_count_for_an_object() -> TestResult {
    let (mut coordinator, mut edge) = link_to_test(1)?;
    let bytes = [7; 6_000];
    let (_, parts) = event(federation_object_id(&bytes), &bytes)?;
    write(&mut edge, &parts[0]).await?;
    for frame in [
        &acknowledgement(1),
        &acknowledgement(2),
        &parts[1],
        &parts[2],
    ] {
        write(&mut edge, frame).await?;
    }
    tokio::time::sleep(INGRESS_STALL_BUDGET - Duration::from_secs(1)).await;
    for _ in 1..=2 {
        let received = coordinator.next().await?;
        assert!(matches!(received.event, LinkEvent::Frame(_)));
    }
    let received = coordinator.next().await?;
    assert!(matches!(received.event, LinkEvent::Object { .. }));
    Ok(())
}

/// The state owner is busy, and the FPONG waits in the connection.
#[tokio::test(start_paused = true)]
async fn an_answer_that_came_in_time_counts_however_late_it_is_read() -> TestResult {
    let (mut coordinator, mut edge) = link_to_test(1)?;
    let Ok(FederationFrame::Ping { nonce, .. }) = edge.next_frame().await else {
        return Err("the relay does not ask".into());
    };
    let answer = FederationFrame::Pong {
        peer_server_id: COORDINATOR,
        nonce,
    };
    for frame in [&acknowledgement(1), &acknowledgement(2), &answer] {
        write(&mut edge, frame).await?;
    }
    tokio::time::sleep(INGRESS_STALL_BUDGET - Duration::from_secs(1)).await;
    write(&mut edge, &acknowledgement(3)).await?;
    for _ in 1..=3 {
        let received = coordinator.next().await?;
        assert!(matches!(received.event, LinkEvent::Frame(_)));
    }
    Ok(())
}

/// The state owner is busy, and a full connection brings the FPONG only when this relay reads on.
#[tokio::test(start_paused = true)]
async fn the_time_in_which_this_relay_does_not_read_does_not_count_for_an_answer() -> TestResult {
    let (mut coordinator, mut edge) = link_to_test(1)?;
    let Ok(FederationFrame::Ping { nonce, .. }) = edge.next_frame().await else {
        return Err("the relay does not ask".into());
    };
    for sequence in 1..=2 {
        write(&mut edge, &acknowledgement(sequence)).await?;
    }
    tokio::time::sleep(INGRESS_STALL_BUDGET - Duration::from_secs(1)).await;
    for _ in 1..=2 {
        coordinator.next().await?;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let answer = FederationFrame::Pong {
        peer_server_id: COORDINATOR,
        nonce,
    };
    for frame in [&answer, &acknowledgement(3)] {
        write(&mut edge, frame).await?;
    }
    coordinator.next().await?;
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_relay_that_takes_nothing_from_a_link_loses_it() -> TestResult {
    // The queue is full in one case, and in the other the budget is spent.
    for is_budget_spent in [false, true] {
        let (coordinator, mut peer) = link_to_test(1)?;
        let started = Instant::now();
        if is_budget_spent {
            coordinator.budget.forget_permits(usize::MAX);
        } else {
            write(&mut peer, &acknowledgement(1)).await?;
        }
        write(&mut peer, &acknowledgement(2)).await?;
        assert_eq!(coordinator.ended().await?, LinkCloseReason::IngressStall);
        assert_eq!(started.elapsed(), INGRESS_STALL_BUDGET);
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn relays_that_send_at_the_same_time_do_not_wait_for_each_other() -> TestResult {
    // The connection holds less than a line, so neither can finish one before the other reads.
    let (at_coordinator, at_edge) = duplex(16);
    let (hub, spoke) = ((COORDINATOR, COORDINATOR_NAME), (EDGE, EDGE_NAME));
    let coordinator = run(at_coordinator, hub, spoke, 16)?;
    let edge = run(at_edge, spoke, hub, 16)?;
    let started = Instant::now();
    coordinator.handle.try_send(
        FederationFrame::OriginReady {
            edge_server_id: EDGE,
            server_incarnation: ServerIncarnation::from_bytes([3; 16]),
        }
        .render(COORDINATOR_NAME)?,
    )?;
    edge.handle
        .try_send(acknowledgement(1).render(EDGE_NAME)?)?;
    for mut end in [coordinator, edge] {
        assert!(matches!(end.next().await?.event, LinkEvent::Frame(_)));
    }
    assert_eq!(started.elapsed(), Duration::ZERO);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_link_ends_for_the_reason_that_its_owner_names() -> TestResult {
    let reason = LinkCloseReason::Violation(Violation::Phase);
    let (coordinator, edge) = link()?;
    coordinator.handle.close(reason);
    assert_eq!(coordinator.ended().await?, reason);
    assert_eq!(edge.ended().await?, LinkCloseReason::PeerClosed);

    let (coordinator, edge) = link()?;
    coordinator.token.cancel();
    assert_eq!(coordinator.ended().await?, LinkCloseReason::Cancelled);
    assert_eq!(edge.ended().await?, LinkCloseReason::PeerClosed);

    let (End { handle, task, .. }, edge) = link()?;
    drop(handle);
    assert_eq!(task.await?, LinkCloseReason::Cancelled);
    assert_eq!(edge.ended().await?, LinkCloseReason::PeerClosed);
    Ok(())
}

/// The peer has asked for more than it reads, so the queue is full and the writer is stuck.
#[tokio::test(start_paused = true)]
async fn a_link_to_a_peer_that_does_not_read_ends_too() -> TestResult {
    let (coordinator, _peer) = link_to_test(16)?;
    let line = || acknowledgement(1).render(COORDINATOR_NAME);
    let full = loop {
        if let Err(refusal) = coordinator.handle.try_send(line()?) {
            break refusal;
        }
        tokio::task::yield_now().await;
    };
    assert_eq!(full, SendRefusal::QueueFull);
    let started = Instant::now();
    let reason = LinkCloseReason::Violation(Violation::SlowConsumer);
    coordinator.handle.close(reason);
    assert_eq!(coordinator.ended().await?, reason);
    // The peer has no longer than this to hear the end.
    assert!(started.elapsed() <= CLOSE_NOTIFY_GRACE);
    Ok(())
}

#[tokio::test]
async fn a_full_queue_and_an_ended_link_refuse_a_line_for_different_reasons() -> TestResult {
    let line = || acknowledgement(1).render(EDGE_NAME);
    let (full, _queue) = link_queue(1);
    let (ended, queue) = link_queue(QUEUE_BYTES);
    drop(queue);
    for (handle, reason) in [(full, SendRefusal::QueueFull), (ended, SendRefusal::Closed)] {
        assert_eq!(handle.try_send(line()?), Err(reason));
        assert_eq!(handle.queued_bytes(), 0);
    }
    Ok(())
}
