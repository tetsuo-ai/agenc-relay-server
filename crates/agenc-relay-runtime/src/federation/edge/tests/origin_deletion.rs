#![forbid(unsafe_code)]

//! What the edge sends about its connections is replayed into the origin table of a coordinator,
//! which takes a deletion only at the generation and the sequence that it holds.

use std::collections::BTreeSet;

use agenc_relay_domain::federation::{
    OperationKey, OriginDeclaration, OriginEntry, OriginKey, OriginPrincipal, OriginStatus,
    OriginTable,
};
use agenc_relay_federation_wire::OriginRecord;
use agenc_relay_types::{MonotonicTick, RequestId};

use super::request_refusals::CONNECTION;
use super::*;
use crate::federation::edge::outgoing;

/// The requests that the coordinator executes before the client has its session.
const EXECUTED: u64 = 3;

/// The coordinator's end of the link.
#[derive(Default)]
struct Coordinator {
    table: OriginTable,
    /// The generation and the next sequence that each deletion named.
    deletions: Vec<(u64, u64)>,
}

impl Coordinator {
    fn ready() -> TestResult<Self> {
        let mut coordinator = Self::default();
        coordinator.table.reset(EDGE, EDGE_INCARNATION)?;
        coordinator.end_declarations()?;
        Ok(coordinator)
    }

    /// Returns the connections that the edge has not declared again.
    fn end_declarations(&mut self) -> TestResult<BTreeSet<OriginKey>> {
        let gone = self.table.declarations_ended(EDGE, EDGE_INCARNATION)?;
        self.table.ready(EDGE, EDGE_INCARNATION)?;
        Ok(gone)
    }

    /// Takes everything that the link has carried. Returns the connections that are gone.
    fn take(&mut self, frames: &[FederationFrame]) -> TestResult<BTreeSet<OriginKey>> {
        let mut gone = BTreeSet::new();
        for frame in frames {
            match frame {
                FederationFrame::OriginReset { .. } => self.table.reset(EDGE, EDGE_INCARNATION)?,
                FederationFrame::OriginEnd { .. } => gone.extend(self.end_declarations()?),
                FederationFrame::OriginAdd { .. } => {
                    let declaration = declaration(frame)?;
                    let change = self.table.proposed_addition(&declaration)?;
                    self.store(declaration.origin, change);
                }
                FederationFrame::OriginUpdate { .. } => {
                    let declaration = declaration(frame)?;
                    let change = self.table.proposed_update(&declaration)?;
                    self.store(declaration.origin, change);
                }
                FederationFrame::OriginDel {
                    origin_id,
                    generation,
                    next_operation_sequence,
                    ..
                } => {
                    let key = key(*origin_id);
                    let change =
                        self.table
                            .proposed_deletion(key, *generation, *next_operation_sequence)?;
                    self.store(key, change);
                    self.deletions.push((*generation, *next_operation_sequence));
                }
                _ => {}
            }
        }
        Ok(gone)
    }

    fn store(&mut self, key: OriginKey, change: Option<OriginEntry>) {
        match change {
            Some(entry) => self.table.restore_origin(key, entry),
            None => self.table.declared_again(&key),
        }
    }

    fn execute(&mut self, origin: OriginKey, count: u64) -> TestResult {
        for sequence in 0..count {
            let operation = OperationKey {
                origin,
                generation: 0,
                sequence,
            };
            let request = RequestId::from_bytes([u8::try_from(sequence)? + 1; 16]);
            self.table
                .classify_request(operation, request, [1; 32], None)?;
            self.table.commit_request(operation, request)?;
        }
        Ok(())
    }
}

fn key(origin_id: agenc_relay_types::OriginId) -> OriginKey {
    OriginKey {
        home_server_id: EDGE,
        server_incarnation: EDGE_INCARNATION,
        origin_id,
    }
}

fn declaration(frame: &FederationFrame) -> TestResult<OriginDeclaration> {
    let (_, fragments) = carrier_of(frame).map_err(LinkCloseReason::label)?;
    let fragment = frame.fragment().ok_or("fragment")?;
    let AssemblyProgress::Complete(object) =
        FragmentAssembler::new().admit(fragments, fragment, 0)?
    else {
        return Err("a declaration fits into one line".into());
    };
    let mut budget = DecodeBudget::new(4_096, 64);
    let decoded = SchemaObject::decode_exact("FederationOrigin", object.as_slice(), &mut budget)?;
    let record = OriginRecord::from_object(&decoded)?;
    Ok(OriginDeclaration {
        origin: key(record.origin_id),
        generation: record.generation,
        principal: OriginPrincipal {
            session: record
                .session
                .map(|session| (session.session_id, session.user_id)),
            account: None,
        },
        object_id: *object.object_id().as_bytes(),
    })
}

/// Both ends of a link that has carried the declaration of one connection and its answer.
/// `EXECUTED` requests have run, and the client has its session.
async fn connected(
    context: &mut StateCoreContext,
) -> TestResult<(EdgeFederation, LinkQueue, Coordinator)> {
    let (mut edge, mut queue) = synchronized_edge();
    edge.connection_opened(context, CONNECTION);
    let frames = queued(&mut queue).await?;
    let mut coordinator = Coordinator::ready()?;
    coordinator.take(&frames)?;
    let answer = acknowledgement(frames.first().ok_or("declaration")?).ok_or("answer")?;
    edge.handle_frame(context, answer)
        .map_err(|violation| format!("the answer was refused: {violation:?}"))?;
    let origin = edge.origins.get_mut(&CONNECTION).ok_or("origin")?;
    coordinator.execute(key(origin.id()), EXECUTED)?;
    origin.sequence = EXECUTED;
    origin.session = Some((
        SessionId::from_bytes([41; 16]),
        UserId::from_bytes([42; 16]),
    ));
    Ok((edge, queue, coordinator))
}

#[tokio::test]
async fn a_deletion_names_the_generation_that_the_link_has_carried() -> TestResult {
    // The update has no room on the link in one case, and in the other it is on its way.
    for is_carried in [false, true] {
        let mut fixture = StateCoreFixture::new(varied_entropy())?;
        let context = fixture.context_mut()?;
        let (mut edge, mut queue, mut coordinator) = connected(context).await?;
        if !is_carried {
            occupy(&edge.live.as_ref().ok_or("link")?.handle.clone())?;
        }
        edge.session_bound(CONNECTION);
        edge.connection_closed(context, CONNECTION, "");
        coordinator.take(&queued(&mut queue).await?)?;
        outgoing::continue_sending(&mut edge);
        coordinator.take(&queued(&mut queue).await?)?;
        let named = if is_carried { (1, 0) } else { (0, EXECUTED) };
        assert_eq!(coordinator.deletions, [named], "is_carried: {is_carried}");
        assert!(
            coordinator
                .table
                .origins_of(EDGE, EDGE_INCARNATION)
                .all(|(_, entry)| entry.status == OriginStatus::Deleted)
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_connection_that_the_link_has_never_carried_leaves_nothing_to_send() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, mut queue) = synchronized_edge();
    occupy(&edge.live.as_ref().ok_or("link")?.handle.clone())?;
    edge.connection_opened(context, CONNECTION);
    edge.connection_closed(context, CONNECTION, "");
    queued(&mut queue).await?;
    outgoing::continue_sending(&mut edge);
    assert_eq!(queued(&mut queue).await?.len(), 0);
    Ok(())
}

/// The link carried the update and ended before the deletion, or right after it.
#[tokio::test]
async fn a_connection_that_closed_is_not_declared_to_the_next_link() -> TestResult {
    for is_deletion_lost in [true, false] {
        let mut fixture = StateCoreFixture::new(varied_entropy())?;
        let context = fixture.context_mut()?;
        let (mut edge, mut queue, mut coordinator) = connected(context).await?;
        edge.session_bound(CONNECTION);
        coordinator.take(&queued(&mut queue).await?)?;
        if !is_deletion_lost {
            edge.connection_closed(context, CONNECTION, "");
            coordinator.take(&queued(&mut queue).await?)?;
        }
        let link = edge.link().ok_or("link")?;
        edge.link_closed(link);
        let now = MonotonicTick::from_ticks(1);
        coordinator.table.link_lost(EDGE, EDGE_INCARNATION, now)?;
        edge.connection_closed(context, CONNECTION, "");

        let mut queue = resync_snapshot_link(&mut edge);
        edge.phase = Phase::Resuming;
        sync::resume_ok(&mut edge, 1, 0).map_err(|error| format!("{error:?}"))?;
        let frames = queued(&mut queue).await?;
        assert!(matches!(
            frames.as_slice(),
            [
                FederationFrame::OriginReset { .. },
                FederationFrame::OriginEnd { .. }
            ]
        ));
        let gone = coordinator.take(&frames)?;
        assert_eq!(gone.len(), usize::from(is_deletion_lost));
        assert!(
            coordinator
                .table
                .origins_of(EDGE, EDGE_INCARNATION)
                .all(|(_, entry)| entry.status != OriginStatus::Live)
        );
    }
    Ok(())
}
