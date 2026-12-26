#![forbid(unsafe_code)]

//! The events of an edge: how long they are kept, how they reach it, and when their rows go.

use agenc_relay_federation_wire::DeliveryCursor;
use agenc_relay_storage::federation_records::{OUTBOX_EVENT_KIND, OutboxEventRecord, outbox_key};
use agenc_relay_storage::{StorageError, StoredKey};
use agenc_relay_types::EventId;

use super::*;
use crate::state_core::projector::OutboundEvent;
use crate::state_core::reconstruct::{invalid_encoding, stale_state};

mod limits;
mod pages;

const PEER: ServerId = ServerId::from_bytes([50; 16]);
const STRANGER: ServerId = ServerId::from_bytes([99; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([51; 16]);

fn event_id(sequence: u64) -> EventId {
    EventId::from_bytes((u128::MAX - u128::from(sequence)).to_be_bytes())
}

fn cursor(sequence: u64) -> DeliveryCursor {
    DeliveryCursor::At {
        delivery_sequence: sequence,
        event_id: event_id(sequence),
    }
}

/// The row of one event of the edge.
fn row(sequence: u64) -> TestResult<OutboxEventRecord> {
    let event = presence_event(UserId::from_bytes([62; 16]))?;
    let header = EventHeader {
        network_id: NETWORK,
        target_server_id: PEER,
        projection_generation: 1,
        coordinator_state_generation: 1,
        delivery_sequence: sequence,
        event_id: event_id(sequence),
        event_kind: event.kind(),
    };
    let arm = crate::federation::codec::events::event_arm_object(&event)
        .map_err(|error| format!("{error:?}"))?;
    let event_object = header.build(&arm)?.encode_canonical()?.as_slice().to_vec();
    Ok(OutboxEventRecord {
        event_id: *header.event_id.as_bytes(),
        event_object_id: *federation_object_id(&event_object).as_bytes(),
        event_object,
    })
}

fn value(row: &OutboxEventRecord) -> TestResult<PersistentRecordValue> {
    let table = TableId::EdgeOutbox;
    let body = row.encode()?;
    let value = PersistentRecordValue::new(table, OUTBOX_EVENT_KIND, 1, 0, None, Vec::new(), body)?;
    Ok(value)
}

/// A coordinator with one edge, and the edge's end of the link.
pub(super) struct Outbox {
    core: StateCoreFixture,
    pub(super) coordinator: FederationCoordinator,
    link: LinkId,
    queue: LinkQueue,
}

/// What reaches the edge.
#[derive(Debug, Eq, PartialEq)]
pub(super) enum Sent {
    /// The event with this sequence.
    Event(u64),
    Result,
}

impl Outbox {
    /// The storage has the rows of these many events. The coordinator has not heard of them, and
    /// the edge is away.
    fn with_rows(events: u64) -> TestResult<Self> {
        let mut records = Vec::new();
        for sequence in 0..events {
            let (key, row) = (outbox_key(PEER, 1, sequence)?, value(&row(sequence)?)?);
            let table = TableId::EdgeOutbox;
            records.push(InitialStorageRecord::new(table, key, 1, row.encode()?)?);
        }
        let mut coordinator = standalone_coordinator(PEER);
        coordinator.config.outbox_objects_per_edge = 4_096;
        let (_, queue) = link_queue(0);
        Ok(Self {
            core: StateCoreFixture::with_registration_router_and_records(
                varied_entropy(),
                records,
            )?,
            coordinator,
            link: LinkId::new(1),
            queue,
        })
    }

    /// The same with an edge that has got all events so far.
    pub(super) fn resumed_with_rows(events: u64) -> TestResult<Self> {
        let mut outbox = Self::with_rows(events)?;
        outbox.connect()?;
        outbox.resume(1, DeliveryCursor::Empty)?;
        Ok(outbox)
    }

    /// Starts the coordinator again over what it has stored.
    fn restart(&mut self) -> TestResult {
        self.core.restart_registration_storage(varied_entropy())?;
        self.coordinator = standalone_coordinator(PEER);
        self.coordinator.config.outbox_objects_per_edge = 4_096;
        self.core.restore_coordinator(&mut self.coordinator)
    }

    /// The batch of these events is stored.
    pub(super) fn deliver(&mut self, sequences: std::ops::Range<u64>) -> TestResult {
        let events = sequences.map(|sequence| {
            let row = row(sequence)?;
            Ok(OutboundEvent {
                target: PEER,
                projection_generation: 1,
                delivery_sequence: sequence,
                event_id: event_id(sequence),
                object_id: FederationHash32::from_bytes(row.event_object_id),
                encoded: row.event_object,
            })
        });
        let events = events.collect::<TestResult<Vec<_>>>()?;
        outbox::deliver(&mut self.coordinator, self.core.context_mut()?, events);
        Ok(())
    }

    /// The batch of a request is stored, whose events were delivered before.
    pub(super) fn send_result(&mut self) -> TestResult {
        let PendingCommit::Request { descriptor, .. } = staged_request(PEER, INCARNATION) else {
            return Err("staged request".into());
        };
        let context = self.core.context_mut()?;
        let to = (self.link, PEER);
        results::send(
            &mut self.coordinator,
            context,
            to,
            descriptor,
            vec![1, 2, 3],
        );
        Ok(())
    }

    /// The link breaks, and the edge comes back without any of the events.
    pub(super) fn reconnect(&mut self) -> TestResult {
        let ended = closed(self.link.get(), PEER);
        self.coordinator.inbound(self.core.context_mut()?, ended);
        self.connect()?;
        self.resume(1, DeliveryCursor::Empty)
    }

    fn connect(&mut self) -> TestResult {
        // It has no room for a thousand events.
        let (handle, queue) = link_queue(1 << 18);
        self.link = LinkId::new(self.link.get() + 1);
        self.queue = queue;
        let established = established(self.link.get(), PEER, INCARNATION, handle);
        self.coordinator
            .inbound(self.core.context_mut()?, established);
        Ok(())
    }

    fn frame(&mut self, frame: FederationFrame) -> TestResult {
        let message = FederationInbound {
            link: self.link,
            peer: PEER,
            event: LinkEvent::Frame(frame),
            charge: None,
        };
        self.coordinator.inbound(self.core.context_mut()?, message);
        Ok(())
    }

    fn resume(&mut self, projection_generation: u64, cursor: DeliveryCursor) -> TestResult {
        self.frame(FederationFrame::Resume {
            coordinator_server_id: COORDINATOR,
            projection_generation,
            cursor,
        })
    }

    fn acknowledge(&mut self, delivery_sequence: u64, event_id: EventId) -> TestResult {
        self.frame(FederationFrame::Ack {
            coordinator_server_id: COORDINATOR,
            delivery_sequence,
            event_id,
        })
    }

    fn state(&mut self) -> TestResult<&mut PeerState> {
        Ok(self.coordinator.peers.get_mut(&PEER).ok_or("peer")?)
    }

    /// The coordinator has nothing to do that anybody waits for.
    fn idle(&mut self) -> TestResult {
        self.coordinator
            .continue_idle_work(self.core.context_mut()?);
        Ok(())
    }

    /// Stores the open batch.
    async fn store(&mut self) -> TestResult {
        self.core.commit_staged_batch().await?;
        self.coordinator.batch_applied(self.core.context_mut()?);
        Ok(())
    }

    /// The storage refuses the open batch.
    fn refuse(&mut self) -> TestResult {
        let core = self.core.state_mut()?;
        core.reject_fixture_batch_before_submission(StorageError::QueueFull)?;
        self.coordinator.batch_rejected(self.core.context_mut()?);
        Ok(())
    }

    /// The sequences of the events whose rows exist.
    fn rows(&mut self) -> TestResult<Vec<u64>> {
        let last = self.state()?.outbox.reserved_next;
        let mut rows = Vec::new();
        for sequence in 0..last {
            let key = outbox_key(PEER, 1, sequence)?;
            if self.core.stored_row_exists(TableId::EdgeOutbox, key)? {
                rows.push(sequence);
            }
        }
        Ok(rows)
    }

    /// How many rows of the first projection generation there are.
    fn rows_before_the_snapshot(&self) -> TestResult<usize> {
        let generations = self.core.rows_of_generations()?;
        Ok(generations.get(&1).copied().unwrap_or(0))
    }

    /// Takes the next line off the link.
    async fn next_frame(&mut self) -> TestResult<FederationFrame> {
        let line = self.queue.recv().await.ok_or("the link is closed")?;
        let text = line.as_str().trim_end_matches("\r\n");
        Ok(parse_frame(text, COORDINATOR_NAME).map_err(|error| format!("{error:?}"))?)
    }

    /// The sequences of the next events that reach the edge.
    async fn next_events(&mut self, count: usize) -> TestResult<Vec<u64>> {
        let sent = self.next_sent(count).await?.into_iter();
        sent.map(|sent| match sent {
            Sent::Event(sequence) => Ok(sequence),
            Sent::Result => Err("nobody has asked for anything".into()),
        })
        .collect()
    }

    /// The next events and results that reach the edge. The coordinator works meanwhile.
    pub(super) async fn next_sent(&mut self, count: usize) -> TestResult<Vec<Sent>> {
        let mut all = Vec::new();
        while all.len() < count {
            tokio::select! {
                biased;
                read = self.core.next_storage_read() => {
                    self.coordinator.storage_read_completed(self.core.context_mut()?, read?);
                }
                line = self.queue.recv() => {
                    let line = line.ok_or("the link is closed")?;
                    let text = line.as_str().trim_end_matches("\r\n");
                    let frame = parse_frame(text, COORDINATOR_NAME);
                    match frame.map_err(|error| format!("{error:?}"))? {
                        FederationFrame::Event { descriptor, .. } => {
                            let sequence = descriptor.delivery_sequence;
                            assert_eq!(descriptor.event_id, event_id(sequence));
                            all.push(Sent::Event(sequence));
                        }
                        FederationFrame::Result { .. } => all.push(Sent::Result),
                        _ => {}
                    }
                    self.coordinator.continue_work(self.core.context_mut()?);
                }
            }
        }
        Ok(all)
    }
}

#[tokio::test]
async fn an_edge_gets_the_events_that_it_has_missed_as_its_link_has_room() -> TestResult {
    let mut outbox = Outbox::with_rows(1_500)?;
    outbox.deliver(0..1_500)?;
    outbox.connect()?;
    outbox.resume(1, DeliveryCursor::Empty)?;
    let events = outbox.next_events(1_500).await?;
    assert!(events.into_iter().eq(0..1_500));
    assert!(matches!(outbox.state()?.delivery, Delivery::Live));
    assert_eq!(outbox.coordinator.counters().events_sent, 1_500);
    Ok(())
}

#[tokio::test]
async fn events_that_a_link_has_no_room_for_follow_in_their_order() -> TestResult {
    let mut outbox = Outbox::resumed_with_rows(1_500)?;
    for batch in 0..15 {
        outbox.deliver(batch * 100..(batch + 1) * 100)?;
    }
    assert!(matches!(
        outbox.state()?.delivery,
        Delivery::FromOutbox { .. }
    ));
    let events = outbox.next_events(1_500).await?;
    assert!(events.into_iter().eq(0..1_500));
    assert!(matches!(outbox.state()?.delivery, Delivery::Live));
    assert_eq!(outbox.coordinator.counters().violations, 0);
    Ok(())
}

#[tokio::test]
async fn a_link_that_has_room_before_anybody_waits_for_it_is_not_forgotten() -> TestResult {
    let mut outbox = Outbox::resumed_with_rows(1_000)?;
    outbox.deliver(0..1_000)?;
    let handle = outbox.state()?.live.as_ref().ok_or("link")?.handle.clone();
    while handle.queued_bytes() > 0 {
        outbox.next_frame().await?;
    }
    let links = outbox.coordinator.links_without_room();
    assert_eq!(links.len(), 1);
    crate::federation::link::room_on_any(&links).await;
    outbox.coordinator.continue_work(outbox.core.context_mut()?);
    assert!(outbox.coordinator.links_without_room().is_empty());
    let read = outbox.core.next_storage_read().await?;
    assert!(outbox.coordinator.owns_storage_read(read.read_id));
    Ok(())
}

#[tokio::test]
async fn an_acknowledgement_covers_all_events_before_it() -> TestResult {
    let mut outbox = Outbox::resumed_with_rows(4)?;
    outbox.deliver(0..4)?;
    outbox.acknowledge(2, event_id(2))?;
    outbox.idle()?;
    let state = &outbox.state()?.outbox;
    assert_eq!((state.cursor, state.unacked.len()), (None, 4));
    outbox.store().await?;
    assert_eq!(outbox.rows()?, [3]);
    let state = &outbox.state()?.outbox;
    assert_eq!(state.cursor, Some((2, event_id(2))));
    assert_eq!(state.unacked.len(), 1);
    let bytes = u64::try_from(row(3)?.event_object.len())?;
    assert_eq!(state.unacked_bytes, bytes);
    let stored = read_peer(&mut outbox.core, PEER).await?;
    assert_eq!(
        stored.cursor.map(|cursor| cursor.delivery_sequence),
        Some(2)
    );
    // The edge may say the same again.
    outbox.acknowledge(2, event_id(2))?;
    assert_eq!(outbox.coordinator.counters().violations, 0);
    assert!(!outbox.coordinator.has_idle_work());
    Ok(())
}

#[tokio::test]
async fn rows_that_can_go_wait_for_a_quiet_moment_unless_they_are_many() -> TestResult {
    let mut outbox = Outbox::resumed_with_rows(200)?;
    outbox.deliver(0..200)?;
    outbox.acknowledge(100, event_id(100))?;
    assert!(outbox.coordinator.has_idle_work());
    assert!(outbox.coordinator.pending.is_none());
    outbox.acknowledge(150, event_id(150))?;
    outbox.store().await?;
    assert_eq!(outbox.rows()?.first(), Some(&151));
    assert!(!outbox.coordinator.has_idle_work());
    Ok(())
}

#[tokio::test]
async fn an_edge_can_only_acknowledge_what_it_has_got() -> TestResult {
    let mut away = Outbox::with_rows(3)?;
    away.deliver(0..3)?;
    away.connect()?;
    let mut waiting = Outbox::with_rows(3)?;
    waiting.deliver(0..3)?;
    waiting.connect()?;
    waiting.resume(1, DeliveryCursor::Empty)?;
    let mut live = Vec::new();
    for _ in 0..2 {
        let mut outbox = Outbox::resumed_with_rows(3)?;
        outbox.deliver(0..3)?;
        live.push(outbox);
    }
    let [foreign, later] = live.try_into().map_err(|_| "two edges")?;
    for (mut outbox, sequence, event_id) in [
        (away, 0, event_id(0)),
        (waiting, 0, event_id(0)),
        (foreign, 1, event_id(2)),
        (later, 3, event_id(3)),
    ] {
        outbox.acknowledge(sequence, event_id)?;
        assert_eq!(outbox.coordinator.counters().violations, 1);
        assert!(outbox.state()?.live.is_none());
        assert_eq!(outbox.state()?.outbox.unacked.len(), 3);
        assert!(!outbox.coordinator.has_idle_work());
    }
    Ok(())
}

#[tokio::test]
async fn rows_that_the_storage_does_not_delete_go_with_the_next_acknowledgement() -> TestResult {
    let mut outbox = Outbox::resumed_with_rows(3)?;
    outbox.deliver(0..3)?;
    outbox.acknowledge(0, event_id(0))?;
    outbox.idle()?;
    outbox.refuse()?;
    assert!(!outbox.coordinator.has_idle_work());
    assert!(outbox.state()?.live.is_some());
    assert_eq!(outbox.rows()?, [0, 1, 2]);
    outbox.acknowledge(1, event_id(1))?;
    outbox.idle()?;
    outbox.store().await?;
    assert_eq!(outbox.rows()?, [2]);
    Ok(())
}

#[tokio::test]
async fn an_edge_resumes_at_once_and_the_rows_that_it_has_stored_go_batch_by_batch() -> TestResult {
    let mut outbox = Outbox::with_rows(600)?;
    outbox.deliver(0..600)?;
    outbox.connect()?;
    outbox.resume(1, cursor(598))?;
    let resumed = outbox.next_frame().await?;
    assert!(matches!(
        resumed,
        FederationFrame::ResumeOk {
            projection_generation: 1,
            next_delivery_sequence: 599,
            ..
        }
    ));
    outbox.store().await?;
    assert_eq!(outbox.rows()?.first(), Some(&256));

    outbox.restart()?;
    assert_eq!(outbox.state()?.outbox.cursor, Some((255, event_id(255))));
    outbox.connect()?;
    outbox.resume(1, cursor(598))?;
    assert_eq!(outbox.next_events(1).await?, [599]);
    outbox.store().await?;
    assert_eq!(outbox.rows()?.first(), Some(&512));
    outbox.idle()?;
    outbox.store().await?;
    assert_eq!(outbox.rows()?, [599]);
    outbox.idle()?;
    assert!(!outbox.coordinator.has_idle_work());
    Ok(())
}

#[tokio::test]
async fn the_events_from_before_a_snapshot_go_batch_by_batch_when_nobody_waits() -> TestResult {
    let mut outbox = Outbox::with_rows(600)?;
    outbox.deliver(0..600)?;
    outbox.connect()?;
    outbox.resume(1, cursor(700))?;
    outbox.store().await?;
    assert_eq!(outbox.state()?.projection_generation, 2);
    for left in [600, 344, 88, 0] {
        assert_eq!(outbox.rows_before_the_snapshot()?, left);
        assert!(!outbox.core.context_mut()?.is_storing());
        assert!(outbox.coordinator.has_idle_work());
        outbox.idle()?;
        if left > 0 {
            outbox.store().await?;
        }
    }
    assert!(!outbox.coordinator.has_idle_work());
    Ok(())
}

#[tokio::test]
async fn rows_that_the_storage_keeps_for_now_go_after_the_next_start() -> TestResult {
    let mut outbox = Outbox::with_rows(3)?;
    outbox.deliver(0..3)?;
    outbox.connect()?;
    outbox.resume(1, cursor(4))?;
    outbox.store().await?;
    outbox.idle()?;
    outbox.refuse()?;
    assert!(!outbox.coordinator.has_idle_work());
    assert!(outbox.state()?.live.is_some());
    assert_eq!(outbox.rows_before_the_snapshot()?, 3);

    outbox.restart()?;
    outbox.idle()?;
    outbox.store().await?;
    assert_eq!(outbox.rows_before_the_snapshot()?, 0);
    Ok(())
}

/// The rows of the events are still there.
#[tokio::test]
async fn an_edge_that_has_lost_what_it_acknowledged_gets_a_snapshot() -> TestResult {
    for cursor in [DeliveryCursor::Empty, cursor(0)] {
        let mut outbox = Outbox::resumed_with_rows(4)?;
        outbox.deliver(0..4)?;
        outbox.acknowledge(1, event_id(1))?;
        outbox.connect()?;
        outbox.resume(1, cursor)?;
        outbox.store().await?;
        let answer = outbox.next_frame().await?;
        assert!(matches!(answer, FederationFrame::ResumeSnapshot { .. }));
    }
    Ok(())
}

#[tokio::test]
async fn an_edge_whose_events_are_gone_gets_a_snapshot() -> TestResult {
    let unknown = DeliveryCursor::At {
        delivery_sequence: 3,
        event_id: event_id(2),
    };
    for (generation, cursor) in [
        (1, DeliveryCursor::Empty),
        (1, cursor(0)),
        (1, unknown),
        (1, cursor(4)),
        (0, cursor(3)),
        (7, cursor(3)),
    ] {
        let mut outbox = Outbox::resumed_with_rows(4)?;
        outbox.deliver(0..4)?;
        outbox.acknowledge(1, event_id(1))?;
        outbox.idle()?;
        outbox.store().await?;
        outbox.connect()?;
        outbox.resume(generation, cursor)?;
        outbox.store().await?;
        let answer = outbox.next_frame().await?;
        assert!(matches!(answer, FederationFrame::ResumeSnapshot { .. }));
        let state = outbox.state()?;
        assert_eq!(state.projection_generation, generation.max(1) + 1);
        assert!(state.outbox.unacked.is_empty());
    }
    Ok(())
}
