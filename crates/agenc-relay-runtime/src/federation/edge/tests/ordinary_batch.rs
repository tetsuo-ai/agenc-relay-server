#![forbid(unsafe_code)]

//! Events that have arrived together are stored together. Nobody hears of them before that.

mod admission;
mod echo;
mod projection;
mod refusals;
mod replacement;
mod resources;
mod results;

use agenc_relay_client_wire::CapabilityState;
use agenc_relay_domain::federation::{DeliveredMessageRecord, DeliveryTarget, ProjectionRecord};
use agenc_relay_storage::StorageFaultInjector;
use agenc_relay_types::MessageId;

use super::*;
use crate::federation::link::LinkHandle;
use crate::sync::Arc;
use crate::test_support::{bind_live_session, seed_session};

struct PrefixFixture {
    core: StateCoreFixture,
    edge: EdgeFederation,
    sink: Arc<FrameSink>,
    handle: LinkHandle,
    queue: LinkQueue,
    recipient: UserId,
}

impl PrefixFixture {
    fn new() -> TestResult<Self> {
        Self::over(StateCoreFixture::new(varied_entropy())?)
    }

    fn over(mut core: StateCoreFixture) -> TestResult<Self> {
        let context = core.context_mut()?;
        let identity = seed_session(context, 1, "recipient", None)?;
        let sink = bind_live_session(context, 1, identity, CapabilityState::default(), true)?;
        let mut edge = resync_edge();
        edge.replica.install(
            1,
            vec![ProjectionRecord::Session(session_record(
                identity.session_id,
                identity.user_id,
                "recipient",
                1,
                1,
            )?)],
        )?;
        let (handle, queue) = link_queue(1 << 20);
        edge.live = Some(LiveLink {
            link: LinkId::new(1),
            handle: handle.clone(),
            coordinator: COORDINATOR_DATABASE,
        });
        edge.phase = Phase::Active;
        Ok(Self {
            core,
            edge,
            sink,
            handle,
            queue,
            recipient: identity.user_id,
        })
    }

    fn receive(&mut self, sequence: u64) -> TestResult {
        let (descriptor, object) = ordinary_message(self.recipient, sequence)?;
        events::receive(&mut self.edge, descriptor, &object, None)
            .map_err(|error| format!("ordinary event refused: {error:?}").into())
    }

    /// The recipient is connected to this edge.
    fn connect(&mut self) -> TestResult<SessionId> {
        let session = self.edge.replica.session(self.recipient);
        let session = session.ok_or("session")?.session_id;
        let connection = ConnectionGeneration::new(1);
        self.edge
            .connection_opened(self.core.context_mut()?, connection);
        let origin = self.edge.origins.get_mut(&connection).ok_or("origin")?;
        origin.session = Some((session, self.recipient));
        Ok(session)
    }

    /// The recipient's connection sends a request.
    fn ask(
        &mut self,
        operation: &FederatedOperation,
        kind: request::PendingKind,
    ) -> TestResult<RequestHeader> {
        let connection = ConnectionGeneration::new(1);
        let context = self.core.context_mut()?;
        let prepared = request::prepare_request(&mut self.edge, context, connection, operation)
            .map_err(|error| format!("request preparation: {error:?}"))?;
        let header = prepared.1;
        request::register_request(&mut self.edge, context, connection, prepared, kind);
        Ok(header)
    }

    /// Hands the edge the result of a request.
    fn receive_result(
        &mut self,
        request: RequestId,
        result: &ResultArm,
    ) -> TestResult<Vec<EdgeCompletion>> {
        let result = result_of(&self.edge, request, result)?;
        self.receive_read_result(result)
    }

    fn receive_read_result(&mut self, result: ReceivedResult) -> TestResult<Vec<EdgeCompletion>> {
        let context = self.core.context_mut()?;
        arrivals::receive_result(&mut self.edge, context, result)
            .map_err(|error| format!("result: {error:?}").into())
    }

    fn receive_event(
        &mut self,
        sequence: u64,
        generation: u64,
        projected: &ProjectedEvent,
    ) -> TestResult {
        let (descriptor, object) = event_object(sequence, generation, projected)?;
        events::receive(&mut self.edge, descriptor, &object, None)
            .map_err(|error| format!("event {sequence}: {error:?}").into())
    }

    /// Stages what has arrived.
    fn take_up(&mut self) -> TestResult {
        let completions = self.edge.continue_work(self.core.context_mut()?);
        assert!(completions.is_empty());
        Ok(())
    }

    fn head(&mut self) -> TestResult<u64> {
        Ok(self.core.context_mut()?.head().storage_commit_sequence)
    }

    fn settle_edge(&mut self) -> TestResult {
        assert!(self.edge.batch_applied(self.core.context_mut()?).is_empty());
        Ok(())
    }

    /// Stores what has arrived, in one batch.
    async fn store(&mut self) -> TestResult {
        self.take_up()?;
        self.core.commit_staged_batch().await?;
        self.settle_edge()
    }

    /// Stores the first event, and opens a batch with the next two.
    async fn queue_prefix(&mut self) -> TestResult {
        self.receive(0)?;
        self.store().await?;
        assert_next_ack(&mut self.queue, 0).await?;
        self.receive(1)?;
        self.receive(2)?;
        self.take_up()?;
        assert!(matches!(
            self.edge.commit,
            Some(PendingCommit::OrdinaryBatch(_))
        ));
        Ok(())
    }

    /// The link has ended because of what the coordinator sent, and nothing waits to be stored.
    fn assert_link_failed(&mut self) -> TestResult {
        assert_eq!(self.edge.counters.violations, 1);
        assert_eq!(self.edge.phase, Phase::Down);
        assert!(self.edge.live.is_none());
        assert!(self.edge.commit.is_none());
        assert!(!self.core.context_mut()?.is_storing());
        Ok(())
    }
}

pub(super) fn event_identity(sequence: u64) -> TestResult<EventId> {
    if let Some(byte) = u8::try_from(sequence)
        .ok()
        .and_then(|byte| byte.checked_add(40))
    {
        return Ok(EventId::from_bytes([byte; 16]));
    }
    let mut bytes = [255; 16];
    bytes
        .get_mut(8..)
        .ok_or("event identity")?
        .copy_from_slice(&sequence.to_be_bytes());
    Ok(EventId::from_bytes(bytes))
}

fn ordinary_message(
    recipient: UserId,
    sequence: u64,
) -> TestResult<(
    agenc_relay_federation_wire::EventDescriptor,
    AssembledObject,
)> {
    let projected = ProjectedEvent::MessageDelivered(DeliveredMessageRecord {
        message_id: MessageId::from_bytes(*event_identity(sequence)?.as_bytes()),
        kind: agenc_relay_domain::MessageKind::Privmsg,
        target: DeliveryTarget::User(recipient, NicknameValue::parse("recipient")?),
        sender: source(UserId::from_bytes([19; 16]), "sender", 2)?,
        target_revision: Revision::new(1),
        received_unix_milliseconds: 1_000,
        tags: Vec::new(),
        body: format!("ordinary prefix event {sequence}"),
    });
    let generation = sequence.checked_add(10).ok_or("generation overflow")?;
    event_object(sequence, generation, &projected)
}

pub(super) fn event_object(
    sequence: u64,
    generation: u64,
    projected: &ProjectedEvent,
) -> TestResult<(
    agenc_relay_federation_wire::EventDescriptor,
    AssembledObject,
)> {
    let event_id = event_identity(sequence)?;
    let header = EventHeader {
        network_id: NETWORK,
        target_server_id: EDGE,
        projection_generation: 1,
        coordinator_state_generation: generation,
        delivery_sequence: sequence,
        event_id,
        event_kind: projected.kind(),
    };
    let bytes = header
        .build(&event_arm_object(projected)?)?
        .encode_canonical()?;
    let descriptor = agenc_relay_federation_wire::EventDescriptor {
        target_server_id: EDGE,
        delivery_sequence: sequence,
        event_id,
        object_id: federation_object_id(bytes.as_slice()),
    };
    let object = resync_assembled(bytes.as_slice(), |fragment| FederationFrame::Event {
        descriptor,
        fragment,
    })?;
    Ok((descriptor, object))
}

fn assert_outputs(sink: &FrameSink, expected: usize) {
    let lines = sink.lines();
    assert_eq!(
        lines.len(),
        expected,
        "one committed prefix must publish every selected event exactly once"
    );
    for (sequence, line) in lines.iter().enumerate() {
        assert!(line.starts_with(":sender!"));
        assert!(line.ends_with(&format!(
            " PRIVMSG recipient :ordinary prefix event {sequence}"
        )));
    }
}

async fn assert_next_ack(queue: &mut LinkQueue, sequence: u64) -> TestResult {
    let line = tokio::time::timeout(std::time::Duration::from_secs(1), queue.recv())
        .await?
        .ok_or("expected a committed FACK")?;
    let frame = parse_frame(line.as_str().trim_end_matches("\r\n"), EDGE_NAME)
        .map_err(|error| format!("acknowledgement grammar: {error:?}"))?;
    let FederationFrame::Ack {
        coordinator_server_id,
        delivery_sequence,
        event_id,
    } = frame
    else {
        return Err("expected an acknowledgement".into());
    };
    assert_eq!(coordinator_server_id, COORDINATOR);
    assert_eq!(delivery_sequence, sequence, "FACK order changed");
    assert_eq!(event_id, event_identity(sequence)?);
    Ok(())
}

#[tokio::test]
async fn events_that_arrived_together_are_stored_in_one_batch_and_then_shown() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let initial_head = fixture.head()?;
    for sequence in 0..3 {
        fixture.receive(sequence)?;
    }
    assert!(fixture.edge.has_work());
    fixture.take_up()?;
    assert!(!fixture.edge.has_work(), "the batch is open");
    assert_outputs(&fixture.sink, 0);
    assert_no_ack(&mut fixture.queue).await?;
    fixture.core.commit_staged_batch().await?;
    assert_eq!(
        fixture.head()?,
        initial_head.checked_add(1).ok_or("head overflow")?
    );
    assert_outputs(&fixture.sink, 3);
    assert_no_ack(&mut fixture.queue).await?;
    fixture.settle_edge()?;
    assert_next_ack(&mut fixture.queue, 2).await?;
    assert_eq!(fixture.handle.queued_bytes(), 0, "it covers all three");
    assert_eq!(fixture.edge.cursor, Some((2, event_identity(2)?)));
    assert_eq!(fixture.edge.counters.events_applied, 3);
    assert!(fixture.edge.commit.is_none());
    assert!(!fixture.edge.has_work());
    assert!(!fixture.core.context_mut()?.is_storing());
    Ok(())
}

#[tokio::test]
async fn an_event_that_arrives_during_a_batch_is_stored_with_the_next_one() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    fixture.receive(0)?;
    fixture.take_up()?;
    fixture.receive(1)?;
    fixture.receive(2)?;
    fixture.take_up()?;
    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_outputs(&fixture.sink, 1);
    assert_next_ack(&mut fixture.queue, 0).await?;
    assert_no_ack(&mut fixture.queue).await?;
    assert!(
        !fixture.core.context_mut()?.is_storing(),
        "others have their turn before the next batch"
    );
    assert!(fixture.edge.has_work());
    fixture.store().await?;
    assert_outputs(&fixture.sink, 3);
    assert_next_ack(&mut fixture.queue, 2).await?;
    Ok(())
}

async fn assert_no_ack(queue: &mut LinkQueue) -> TestResult {
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(2), queue.recv())
            .await
            .is_err(),
        "an acknowledgment became visible before its receipt"
    );
    Ok(())
}

/// The first event is stored, and a batch with the next two is open.
async fn queued_prefix() -> TestResult<PrefixFixture> {
    let mut fixture = PrefixFixture::new()?;
    fixture.queue_prefix().await?;
    Ok(fixture)
}

#[tokio::test]
async fn rejected_ordinary_prefix_publishes_nothing_and_replays_exactly() -> TestResult {
    let mut fixture = queued_prefix().await?;
    let mut before = fixture.edge.replica.clone();
    before.take_back();
    let head = fixture.head()?;
    fixture
        .core
        .state_mut()?
        .reject_fixture_batch_before_submission(
            agenc_relay_storage::StorageError::FilesystemRejected(
                agenc_relay_storage::FilesystemCause::IoFailure,
            ),
        )?;
    fixture.edge.batch_rejected();
    assert_outputs(&fixture.sink, 1);
    assert_eq!(fixture.head()?, head);
    assert_eq!(fixture.handle.queued_bytes(), 0);
    assert!(fixture.edge.replica == before);
    assert_eq!(fixture.edge.cursor, Some((0, event_identity(0)?)));
    assert!(fixture.edge.commit.is_none());
    let (handle, queue) = link_queue(1 << 20);
    fixture.handle = handle.clone();
    fixture.queue = queue;
    fixture.edge.live = Some(LiveLink {
        link: LinkId::new(2),
        handle,
        coordinator: COORDINATOR_DATABASE,
    });
    fixture.edge.phase = Phase::Active;
    fixture.receive(1)?;
    fixture.receive(2)?;
    fixture.store().await?;
    assert_next_ack(&mut fixture.queue, 2).await?;
    assert_outputs(&fixture.sink, 3);
    Ok(())
}

/// It is installed as soon as it is ready, and storage counts it like a batch.
#[tokio::test]
async fn a_checkpoint_between_staging_and_storing_does_not_end_the_link() -> TestResult {
    let mut core = StateCoreFixture::new(Vec::new())?;
    let storage = StorageFaultInjector::disabled().with_checkpoint_after(1);
    core.restart_with_faults(varied_entropy(), false, storage)?;
    let mut fixture = PrefixFixture::over(core)?;
    fixture.queue_prefix().await?;
    let head = fixture.head()?;
    fixture.core.install_checkpoint().await?;
    assert_eq!(fixture.head()?, head + 1);

    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_eq!(fixture.head()?, head + 2);
    assert_eq!(fixture.edge.counters.violations, 0);
    assert_eq!(fixture.edge.cursor, Some((2, event_identity(2)?)));
    assert_next_ack(&mut fixture.queue, 2).await?;
    assert_outputs(&fixture.sink, 3);
    Ok(())
}

#[tokio::test]
async fn events_are_stored_and_shown_although_their_link_is_lost() -> TestResult {
    let mut fixture = queued_prefix().await?;
    fixture.edge.link_closed(LinkId::new(1));
    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_outputs(&fixture.sink, 3);
    assert_eq!(fixture.edge.cursor, Some((2, event_identity(2)?)));
    assert_no_ack(&mut fixture.queue).await?;
    Ok(())
}

#[tokio::test]
async fn a_full_queue_of_events_is_one_batch_with_one_acknowledgement() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let initial_head = fixture.head()?;
    for sequence in 0..256 {
        fixture.receive(sequence)?;
    }
    fixture.take_up()?;
    let Some(PendingCommit::OrdinaryBatch(pending)) = &fixture.edge.commit else {
        return Err("full prefix was not batched".into());
    };
    assert_eq!(pending.events, 256);
    fixture.core.commit_staged_batch().await?;
    fixture.settle_edge()?;
    assert_eq!(fixture.head()?, initial_head.checked_add(1).ok_or("head")?);
    assert_next_ack(&mut fixture.queue, 255).await?;
    assert_outputs(&fixture.sink, 256);
    assert_eq!(fixture.handle.queued_bytes(), 0);
    assert_eq!(fixture.edge.phase, Phase::Active);
    Ok(())
}

#[tokio::test]
async fn an_event_that_skips_the_next_sequence_ends_the_link() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    fixture.receive(0)?;
    fixture.receive(2)?;
    fixture.take_up()?;
    fixture.assert_link_failed()?;
    assert_eq!(fixture.edge.cursor, None);
    assert_outputs(&fixture.sink, 0);
    Ok(())
}
