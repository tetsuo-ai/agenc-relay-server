#![forbid(unsafe_code)]

//! What an edge refuses while it receives a snapshot. A refusal ends the link. It has changed
//! nothing, so the right line would still be taken after it.

use agenc_relay_domain::federation::ProjectionRecord;
use agenc_relay_federation_wire::{
    FederationHash32, ProjectionEntryHeader, SnapshotIdentity, snapshot_digest,
};

use super::*;

const GENERATION: u64 = 2;

/// Two sessions in their order, as the objects of a snapshot.
fn entries(network: NetworkId, target: ServerId, generation: u64) -> TestResult<Vec<Vec<u8>>> {
    let mut records = Vec::new();
    for seed in [1_u8, 2] {
        records.push(ProjectionRecord::Session(session_record(
            SessionId::from_bytes([seed; 16]),
            UserId::from_bytes([seed; 16]),
            &format!("snap{seed}"),
            1,
            seed,
        )?));
    }
    records.sort_by_key(ProjectionRecord::key);
    records
        .iter()
        .map(|record| {
            let arm = crate::federation::codec::projection::projection_arm_object(record)?;
            let entry = ProjectionEntryHeader {
                network_id: network,
                target_server_id: target,
                projection_generation: generation,
                projection_kind: crate::federation::codec::projection::projection_kind(record),
            }
            .build(&arm)?;
            Ok(entry.encode_canonical()?.as_slice().to_vec())
        })
        .collect()
}

fn identity_of(objects: &[Vec<u8>]) -> TestResult<SnapshotIdentity> {
    let ids: Vec<_> = objects
        .iter()
        .map(|bytes| federation_object_id(bytes))
        .collect();
    Ok(SnapshotIdentity {
        snapshot_token: FederationHash32::from_bytes([86; 32]),
        recovery_epoch: COORDINATOR_EPOCH,
        projection_generation: GENERATION,
        state_generation: 10,
        snapshot_digest: snapshot_digest(&COORDINATOR_EPOCH, GENERATION, 10, &ids)?,
    })
}

struct Scene {
    fixture: StateCoreFixture,
    edge: EdgeFederation,
    objects: Vec<Vec<u8>>,
    identity: SnapshotIdentity,
    _queue: LinkQueue,
}

impl Scene {
    /// An edge that waits for the first line of a snapshot.
    fn new() -> TestResult<Self> {
        let fixture = StateCoreFixture::new(varied_entropy())?;
        let mut edge = resync_edge();
        let queue = resync_snapshot_link(&mut edge);
        let objects = entries(NETWORK, EDGE, GENERATION)?;
        let identity = identity_of(&objects)?;
        Ok(Self {
            fixture,
            edge,
            objects,
            identity,
            _queue: queue,
        })
    }

    fn frame(&mut self, frame: FederationFrame) -> TestResult<Option<Violation>> {
        Ok(self
            .edge
            .handle_frame(self.fixture.context_mut()?, frame)
            .err())
    }

    fn begin(&mut self, identity: SnapshotIdentity, count: u64) -> TestResult<Option<Violation>> {
        self.frame(FederationFrame::SnapshotBegin {
            edge_server_id: EDGE,
            identity,
            entry_count: count,
        })
    }

    fn entry(
        &mut self,
        token: FederationHash32,
        index: u32,
        claimed: FederationHash32,
        bytes: &[u8],
    ) -> TestResult<Option<Violation>> {
        let object = resync_assembled(bytes, |fragment| FederationFrame::SnapshotEntry {
            edge_server_id: EDGE,
            snapshot_token: token,
            entry_index: index,
            object_id: claimed,
            fragment,
        })?;
        let carrier = ObjectCarrier::SnapshotEntry {
            edge_server_id: EDGE,
            snapshot_token: token,
            entry_index: index,
            object_id: claimed,
        };
        Ok(self
            .edge
            .handle_object(self.fixture.context_mut()?, carrier, object, None)
            .err())
    }

    fn honest_entry(&mut self, index: usize) -> TestResult<Option<Violation>> {
        let bytes = self.objects.get(index).ok_or("entry")?.clone();
        let token = self.identity.snapshot_token;
        self.entry(
            token,
            u32::try_from(index)?,
            federation_object_id(&bytes),
            &bytes,
        )
    }

    fn end(&mut self, token: FederationHash32) -> TestResult<Option<Violation>> {
        self.frame(FederationFrame::SnapshotEnd {
            edge_server_id: EDGE,
            snapshot_token: token,
        })
    }

    /// Takes the right lines from this entry to the end.
    fn finishes_from(&mut self, next_entry: usize) -> TestResult {
        for index in next_entry..self.objects.len() {
            assert_eq!(self.honest_entry(index)?, None);
        }
        assert_eq!(self.end(self.identity.snapshot_token)?, None);
        assert_eq!(self.edge.phase, Phase::Snapshot);
        Ok(())
    }
}

#[tokio::test]
async fn a_snapshot_is_refused_at_once_if_its_first_line_does_not_fit() -> TestResult {
    let forgeries: [fn(&mut SnapshotIdentity, &mut u64); 3] = [
        |identity, _| identity.recovery_epoch = RecoveryEpoch::from_bytes([1; 16]),
        |_, count| *count = u64::MAX,
        |identity, _| identity.projection_generation = 0,
    ];
    for forge in forgeries {
        let mut scene = Scene::new()?;
        let (mut identity, mut count) = (scene.identity, 2);
        forge(&mut identity, &mut count);
        assert_eq!(scene.begin(identity, count)?, Some(Violation::Consistency));
        assert!(scene.edge.snapshot.is_none());
        assert_eq!(scene.begin(scene.identity, 2)?, None);
        scene.finishes_from(0)?;
    }
    Ok(())
}

#[tokio::test]
async fn a_line_out_of_turn_is_refused_and_changes_nothing() -> TestResult {
    let mut scene = Scene::new()?;
    let out_of_phase = [
        FederationFrame::ResumeOk {
            edge_server_id: EDGE,
            projection_generation: 0,
            next_delivery_sequence: 0,
        },
        FederationFrame::ResumeSnapshot {
            edge_server_id: EDGE,
        },
    ];
    for frame in out_of_phase {
        assert_eq!(scene.frame(frame)?, Some(Violation::Phase));
        assert_eq!(scene.edge.phase, Phase::Snapshot);
    }
    let ready = FederationFrame::OriginReady {
        edge_server_id: EDGE,
        server_incarnation: EDGE_INCARNATION,
    };
    assert_eq!(scene.frame(ready)?, Some(Violation::Phase));
    let active = FederationFrame::SnapshotActive {
        edge_server_id: EDGE,
        identity: scene.identity,
    };
    assert_eq!(scene.frame(active)?, Some(Violation::Phase));
    assert_eq!(scene.begin(scene.identity, 2)?, None);
    assert_eq!(scene.begin(scene.identity, 2)?, Some(Violation::Phase));
    let early = FederationFrame::SnapshotActive {
        edge_server_id: EDGE,
        identity: scene.identity,
    };
    assert_eq!(scene.frame(early)?, Some(Violation::Phase));
    assert!(scene.edge.replica.projection_generation() < GENERATION);
    scene.finishes_from(0)?;
    let token = scene.identity.snapshot_token;
    assert_eq!(scene.end(token)?, Some(Violation::Phase), "a second end");
    Ok(())
}

#[tokio::test]
async fn a_snapshot_begins_only_after_the_coordinator_has_announced_it() -> TestResult {
    let mut scene = Scene::new()?;
    scene.edge.phase = Phase::Resuming;
    assert_eq!(scene.begin(scene.identity, 2)?, Some(Violation::Phase));
    assert!(scene.edge.snapshot.is_none());
    let announced = FederationFrame::ResumeSnapshot {
        edge_server_id: EDGE,
    };
    assert_eq!(scene.frame(announced)?, None);
    assert_eq!(scene.begin(scene.identity, 2)?, None);
    scene.finishes_from(0)
}

#[tokio::test]
async fn a_line_for_another_edge_is_refused() -> TestResult {
    let mut scene = Scene::new()?;
    let identity = scene.identity;
    let edge_server_id = ServerId::from_bytes([9; 16]);
    let server_incarnation = EDGE_INCARNATION;
    for frame in [
        FederationFrame::ResumeOk {
            edge_server_id,
            projection_generation: 0,
            next_delivery_sequence: 0,
        },
        FederationFrame::ResumeSnapshot { edge_server_id },
        FederationFrame::SnapshotBegin {
            edge_server_id,
            identity,
            entry_count: 2,
        },
        FederationFrame::SnapshotEnd {
            edge_server_id,
            snapshot_token: identity.snapshot_token,
        },
        FederationFrame::SnapshotActive {
            edge_server_id,
            identity,
        },
        FederationFrame::OriginReady {
            edge_server_id,
            server_incarnation,
        },
        FederationFrame::OriginAck {
            edge_server_id,
            server_incarnation,
            origin_id: OriginId::from_bytes([1; 16]),
            generation: 1,
            object_id: None,
        },
    ] {
        assert_eq!(scene.frame(frame)?, Some(Violation::Misaddressed));
    }
    assert!(scene.edge.snapshot.is_none());
    Ok(())
}

#[tokio::test]
async fn a_line_for_an_earlier_start_of_the_edge_is_refused() -> TestResult {
    let mut scene = Scene::new()?;
    scene.edge.phase = Phase::Origins;
    let ready = |server_incarnation| FederationFrame::OriginReady {
        edge_server_id: EDGE,
        server_incarnation,
    };
    let earlier = ready(ServerIncarnation::from_bytes([1; 16]));
    assert_eq!(scene.frame(earlier)?, Some(Violation::Misaddressed));
    assert_eq!(scene.edge.phase, Phase::Origins);
    assert_eq!(scene.frame(ready(EDGE_INCARNATION))?, None);
    assert_eq!(scene.edge.phase, Phase::Active);
    Ok(())
}

#[tokio::test]
async fn an_entry_that_does_not_belong_to_the_snapshot_is_refused() -> TestResult {
    let mut scene = Scene::new()?;
    assert_eq!(scene.begin(scene.identity, 2)?, None);
    let first = scene.objects.first().ok_or("first")?.clone();
    let id = federation_object_id(&first);
    let token = scene.identity.snapshot_token;
    let other = FederationHash32::from_bytes([1; 32]);
    let refused = Some(Violation::Consistency);
    let misaddressed = Some(Violation::Misaddressed);
    assert_eq!(scene.entry(other, 0, id, &first)?, refused);
    assert_eq!(scene.entry(token, 1, id, &first)?, refused);
    assert_eq!(scene.entry(token, 0, other, &first)?, misaddressed);
    let other_network = NetworkId::from_bytes([1; 32]);
    for (network, target, generation, violation) in [
        (other_network, EDGE, GENERATION, misaddressed),
        (NETWORK, HUB, GENERATION, misaddressed),
        (NETWORK, EDGE, GENERATION + 1, refused),
    ] {
        let forged = entries(network, target, generation)?;
        let bytes = forged.first().ok_or("forged")?;
        let claimed = federation_object_id(bytes);
        assert_eq!(scene.entry(token, 0, claimed, bytes)?, violation);
    }
    assert_eq!(scene.honest_entry(0)?, None);
    // The same entry does not come twice.
    assert_eq!(scene.entry(token, 1, id, &first)?, refused);
    assert_eq!(scene.end(token)?, refused);
    assert_eq!(scene.end(other)?, refused);
    assert_eq!(scene.honest_entry(1)?, None);
    let beyond = scene.objects.first().ok_or("first")?.clone();
    assert_eq!(scene.entry(token, 2, id, &beyond)?, refused);
    scene.finishes_from(2)
}

/// Its entries would take up memory until the next snapshot comes.
#[tokio::test]
async fn half_a_snapshot_is_forgotten_with_its_link() -> TestResult {
    let mut scene = Scene::new()?;
    assert_eq!(scene.begin(scene.identity, 2)?, None);
    assert_eq!(scene.honest_entry(0)?, None);
    scene.edge.fail_link(Violation::Phase);
    assert!(scene.edge.snapshot.is_none());
    Ok(())
}

#[tokio::test]
async fn a_snapshot_with_other_entries_than_its_digest_says_is_refused() -> TestResult {
    let mut scene = Scene::new()?;
    let mut identity = scene.identity;
    identity.snapshot_digest = FederationHash32::from_bytes([1; 32]);
    assert_eq!(scene.begin(identity, 2)?, None);
    assert_eq!(scene.honest_entry(0)?, None);
    assert_eq!(scene.honest_entry(1)?, None);
    assert_eq!(
        scene.end(identity.snapshot_token)?,
        Some(Violation::Consistency)
    );
    assert!(scene.edge.replica.projection_generation() < GENERATION);
    assert!(!scene.fixture.context_mut()?.is_storing());
    Ok(())
}
