#![forbid(unsafe_code)]

//! The coordinator starts again after it has refused a declaration. It refuses the same
//! declaration once more, and the edge gets ready all the same. The edge deletes the connection
//! with the refused generation, before it is ready or afterwards.

use agenc_relay_domain::federation::{OriginKey, OriginStatus};

use super::*;

const SEED: u8 = 56;

/// One coordinator over real storage, rebuilt from it on demand, and the
/// edge whose links it serves, driven batch by batch.
struct Restartable {
    core: StateCoreFixture,
    coordinator: FederationCoordinator,
    edge: Edge,
}

impl Restartable {
    fn new() -> TestResult<Self> {
        let (inbox, _unused) = mpsc::channel(1);
        let edge = Edge::new(inbox, SEED);
        Ok(Self {
            core: StateCoreFixture::with_registration_router(varied_entropy())?,
            coordinator: standalone_coordinator(edge.server_id),
            edge,
        })
    }

    /// Rebuilds the coordinator from what storage holds.
    fn restart(&mut self) -> TestResult {
        self.coordinator = standalone_coordinator(self.edge.server_id);
        self.core.restore_coordinator(&mut self.coordinator)
    }

    /// Establishes link `number` and resets the edge's origins on it.
    fn link(&mut self, number: u64) -> TestResult {
        let (handle, queue) = link_queue(1 << 20);
        self.edge.handle = handle.clone();
        self.edge.queue = queue;
        self.edge.link = LinkId::new(number);
        let peer = self.edge.server_id;
        let incarnation = self.edge.incarnation;
        let context = self.core.context_mut()?;
        self.coordinator
            .inbound(context, established(number, peer, incarnation, handle));
        deliver_live(&mut self.coordinator, peer)?;
        self.coordinator
            .inbound(context, reset_frame(number, peer, incarnation));
        Ok(())
    }

    /// The edge has declared all of its origins on this link.
    fn declared_all(&mut self) -> TestResult {
        let (link, peer) = (self.edge.link.get(), self.edge.server_id);
        let context = self.core.context_mut()?;
        self.coordinator
            .inbound(context, end_frame(link, peer, self.edge.incarnation));
        Ok(())
    }

    /// Commits every staged batch and applies its receipt.
    async fn settle(&mut self) -> TestResult {
        for _ in 0..16 {
            if !self.core.context_mut()?.is_storing() {
                return Ok(());
            }
            self.core.commit_staged_batch().await?;
            self.coordinator.batch_applied(self.core.context_mut()?);
        }
        Err("staged batches kept coming".into())
    }

    /// Hands the coordinator one declaration of `origin`, and returns its object identity.
    fn declare(&mut self, origin: &Origin, update: bool) -> TestResult<[u8; 32]> {
        let record = origin.record(&self.edge);
        let bytes = record.to_object()?.encode_canonical()?.as_slice().to_vec();
        let object_id = federation_object_id(&bytes);
        let descriptor = OriginDescriptor {
            coordinator_server_id: COORDINATOR,
            server_incarnation: self.edge.incarnation,
            origin_id: origin.id,
            generation: origin.generation,
            object_id,
        };
        let context = self.core.context_mut()?;
        inbound_object(
            &mut self.coordinator,
            context,
            &mut self.edge,
            &bytes,
            |fragment| {
                if update {
                    FederationFrame::OriginUpdate {
                        descriptor,
                        fragment,
                    }
                } else {
                    FederationFrame::OriginAdd {
                        descriptor,
                        fragment,
                    }
                }
            },
        )?;
        Ok(*object_id.as_bytes())
    }

    /// Hands the coordinator the edge's deletion of `origin` at `generation`
    /// and sequence zero.
    fn delete(&mut self, origin: &Origin, generation: u64) -> TestResult {
        let link = self.edge.link;
        let peer = self.edge.server_id;
        let frame = FederationFrame::OriginDel {
            coordinator_server_id: COORDINATOR,
            server_incarnation: self.edge.incarnation,
            origin_id: origin.id,
            generation,
            next_operation_sequence: 0,
        };
        self.coordinator.inbound(
            self.core.context_mut()?,
            FederationInbound {
                link,
                peer,
                event: LinkEvent::Frame(frame),
                charge: None,
            },
        );
        Ok(())
    }

    /// Every frame the coordinator queued on the current link; the link
    /// must still be up.
    async fn frames(&mut self) -> TestResult<Vec<FederationFrame>> {
        let mut frames = Vec::new();
        while self.edge.handle.queued_bytes() != 0 {
            let line = self.edge.queue.recv().await.ok_or("the link closed")?;
            let text = line.as_str().trim_end_matches("\r\n");
            frames.push(
                parse_frame(text, COORDINATOR_NAME)
                    .map_err(|error| format!("queued federation frame: {error:?}"))?,
            );
        }
        if !self
            .coordinator
            .link_is_live(self.edge.link, self.edge.server_id)
        {
            return Err("the coordinator failed the link".into());
        }
        Ok(frames)
    }

    fn key(&self, origin: &Origin) -> OriginKey {
        OriginKey {
            home_server_id: self.edge.server_id,
            server_incarnation: self.edge.incarnation,
            origin_id: origin.id,
        }
    }
}

/// Whether `frames` acknowledge `origin` at `generation`.
fn acknowledges(frames: &[FederationFrame], origin: &Origin, generation: u64) -> bool {
    frames.iter().any(|frame| {
        matches!(frame, FederationFrame::OriginAck { origin_id, generation: acked, .. }
            if *origin_id == origin.id && *acked == generation)
    })
}

fn ready(frames: &[FederationFrame]) -> bool {
    frames
        .iter()
        .any(|frame| matches!(frame, FederationFrame::OriginReady { .. }))
}

/// Refuses the declaration of a session that has ended, and starts the coordinator again. Returns
/// the fixture, the refused origin at its refused generation, and another live origin.
async fn refused_and_restarted() -> TestResult<(Restartable, Origin, Origin)> {
    let mut fixture = Restartable::new()?;
    fixture.link(1)?;
    fixture.declared_all()?;
    fixture.settle().await?;
    let mut origin = Origin::new(57);
    let mut other = Origin::new(58);
    for declared in [&mut origin, &mut other] {
        declared.object_id = fixture.declare(declared, false)?;
        fixture.settle().await?;
    }
    let user = host_session(&mut fixture.core, fixture.edge.server_id, "kate").await?;
    let domain = fixture.core.context_mut()?.domain();
    let session = domain.session(user).ok_or("hosted session")?.session_id();
    let ended = domain.plan_session_disconnected(user)?;
    fixture.core.store_plan(ended).await?;
    origin.session = Some((session, user));
    assert!(acknowledges(&fixture.frames().await?, &origin, 0));
    origin.advance_generation();
    let _refused = fixture.declare(&origin, true)?;
    fixture.settle().await?;
    assert!(!acknowledges(&fixture.frames().await?, &origin, 1));
    fixture.restart()?;
    // The closure is durable: the origin was reloaded deleted at the
    // generation and next sequence it held.
    let entry = fixture
        .coordinator
        .origins
        .origin(&fixture.key(&origin))
        .ok_or("reloaded origin")?;
    assert_eq!(entry.status, OriginStatus::Deleted);
    assert_eq!((entry.generation, entry.deleted_after), (0, Some(0)));
    Ok((fixture, origin, other))
}

#[tokio::test]
async fn a_refusal_replayed_after_a_restart_is_refused_again_and_its_deletion_acknowledged()
-> TestResult {
    let (mut fixture, origin, other) = Box::pin(refused_and_restarted()).await?;
    fixture.link(2)?;
    fixture.settle().await?;
    // The replayed refused declaration is refused again: nothing is staged
    // or acknowledged.
    let _replayed = fixture.declare(&origin, true)?;
    assert!(!fixture.core.context_mut()?.is_storing());
    let _other = fixture.declare(&other, false)?;
    fixture.declared_all()?;
    fixture.settle().await?;
    let frames = fixture.frames().await?;
    assert!(acknowledges(&frames, &other, 0));
    assert!(!acknowledges(&frames, &origin, 1));
    assert!(ready(&frames), "the closed origin does not hold READY back");
    // The edge's deletion after READY names the refused generation.
    fixture.delete(&origin, 1)?;
    fixture.settle().await?;
    assert!(acknowledges(&fixture.frames().await?, &origin, 1));
    Ok(())
}

#[tokio::test]
async fn a_refused_origin_deleted_during_the_reset_after_a_restart_is_acknowledged() -> TestResult {
    let (mut fixture, origin, other) = Box::pin(refused_and_restarted()).await?;
    fixture.link(2)?;
    fixture.settle().await?;
    // The edge's connection ended while the coordinator was away: it deletes
    // the origin at the refused generation instead of replaying it.
    fixture.delete(&origin, 1)?;
    fixture.settle().await?;
    assert!(acknowledges(&fixture.frames().await?, &origin, 1));
    let _other = fixture.declare(&other, false)?;
    fixture.declared_all()?;
    fixture.settle().await?;
    let frames = fixture.frames().await?;
    assert!(acknowledges(&frames, &other, 0));
    assert!(ready(&frames));
    Ok(())
}
