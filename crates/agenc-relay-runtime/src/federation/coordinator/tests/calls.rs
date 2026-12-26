#![forbid(unsafe_code)]

//! What clients of edges ask for their encrypted conversations, and what they hear from the
//! coordinator.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::framing::Kind;
use agenc_relay_conversations::service::{Call, Failure, Notice, Notify};
use agenc_relay_types::PublicCloak;

use super::*;
use crate::connection::{Joined, ServiceObject};
use crate::conversations::{Asker, BUSY, refusal};

const FIRST: ServerId = ServerId::from_bytes([50; 16]);
const SECOND: ServerId = ServerId::from_bytes([51; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([52; 16]);

/// A coordinator with links to two edges. The number of a link is that of its edge.
struct Scene {
    fixture: StateCoreFixture,
    coordinator: FederationCoordinator,
    first: LinkQueue,
    second: LinkQueue,
}

impl Scene {
    fn new() -> TestResult<Self> {
        let mut fixture = StateCoreFixture::with_registration_router(varied_entropy())?;
        let context = fixture.context_mut()?;
        let mut coordinator = standalone_coordinator_pair(FIRST, SECOND);
        let mut link = |number, edge| -> TestResult<LinkQueue> {
            let (handle, queue) = link_queue(1 << 20);
            coordinator.inbound(context, established(number, edge, INCARNATION, handle));
            synchronized_peer_fixture(&mut coordinator, edge, INCARNATION)?;
            Ok(queue)
        };
        let (first, second) = (link(1, FIRST)?, link(2, SECOND)?);
        Ok(Self {
            fixture,
            coordinator,
            first,
            second,
        })
    }

    /// An object from an edge. `None`: this relay had no memory for it.
    fn take(
        &mut self,
        (link, edge): (u64, ServerId),
        number: u32,
        object: Option<&[u8]>,
    ) -> TestResult<Option<super::calls::ClientCall>> {
        let memory = self.fixture.context_mut()?.backing_reservations();
        let object = object.map(|bytes| -> TestResult<ServiceObject> {
            Ok(ServiceObject::new(
                bytes,
                Some(memory.reserve(bytes.len())?),
            ))
        });
        let joined = Joined {
            kind: Kind::Call,
            id: number,
            object: object.transpose()?,
        };
        let message = FederationInbound {
            link: LinkId::new(link),
            peer: edge,
            event: LinkEvent::Service(joined),
            charge: None,
        };
        Ok(self
            .coordinator
            .take_in(self.fixture.context_mut()?, message))
    }

    fn has_link(&self, edge: ServerId) -> bool {
        let peer = self.coordinator.peers.get(&edge);
        peer.is_some_and(|peer| peer.live.is_some())
    }
}

fn call(user: UserId, request: &[u8]) -> TestResult<Vec<u8>> {
    let request = request.to_vec();
    Ok(Call { user, request }.encode()?)
}

#[tokio::test]
async fn the_request_of_an_edges_client_is_for_the_service() -> TestResult {
    let mut scene = Scene::new()?;
    let user = host_session(&mut scene.fixture, FIRST, "alice").await?;
    let bytes = call(user, b"request")?;
    let taken = scene.take((1, FIRST), 7, Some(&bytes))?.ok_or("a call")?;
    let asker = Asker::Edge {
        link: LinkId::new(1),
        call: 7,
    };
    assert_eq!((taken.asker, taken.user), (asker, user));
    let (request, memory) = taken.request.into_parts();
    assert_eq!(*request, *b"request");
    assert!(
        memory.is_some(),
        "the request is there until it is answered"
    );
    Ok(())
}

/// The client has gone, or its session has ended. The edge hears that in another way.
#[tokio::test]
async fn nobody_waits_for_the_answer_when_the_session_or_the_link_has_ended() -> TestResult {
    let mut scene = Scene::new()?;
    let unknown = call(UserId::from_bytes([9; 16]), b"request")?;
    assert!(scene.take((1, FIRST), 1, Some(&unknown))?.is_none());
    let user = host_session(&mut scene.fixture, FIRST, "alice").await?;
    let bytes = call(user, b"request")?;
    assert!(scene.take((3, FIRST), 1, Some(&bytes))?.is_none());
    assert!(scene.has_link(FIRST) && scene.has_link(SECOND));
    assert_eq!(scene.first.take_objects()?, []);
    Ok(())
}

#[tokio::test]
async fn a_call_to_a_coordinator_that_stops_ends_the_link() -> TestResult {
    let mut scene = Scene::new()?;
    let user = host_session(&mut scene.fixture, FIRST, "alice").await?;
    let bytes = call(user, b"request")?;
    scene.fixture.context_mut()?.quiesce_for_test();
    assert!(scene.take((1, FIRST), 1, Some(&bytes))?.is_none());
    assert!(!scene.has_link(FIRST) && scene.has_link(SECOND));
    assert_eq!(scene.first.ended().await, LinkCloseReason::Cancelled);
    Ok(())
}

#[tokio::test]
async fn an_edge_asks_only_for_its_own_clients() -> TestResult {
    for home in [SECOND, COORDINATOR] {
        let mut scene = Scene::new()?;
        let user = host_session(&mut scene.fixture, home, "alice").await?;
        let bytes = call(user, b"request")?;
        assert!(scene.take((1, FIRST), 1, Some(&bytes))?.is_none());
        assert!(!scene.has_link(FIRST) && scene.has_link(SECOND));
        let reason = scene.first.ended().await;
        assert_eq!(reason, LinkCloseReason::Violation(Violation::Origin));
    }
    Ok(())
}

/// The edge has a new link and has not declared its clients again.
#[tokio::test]
async fn an_edge_asks_for_its_clients_only_when_it_is_ready() -> TestResult {
    let mut scene = Scene::new()?;
    let user = host_session(&mut scene.fixture, FIRST, "alice").await?;
    let bytes = call(user, b"request")?;
    let (handle, queue) = link_queue(1 << 20);
    let again = established(3, FIRST, INCARNATION, handle);
    scene
        .coordinator
        .inbound(scene.fixture.context_mut()?, again);
    assert!(scene.has_link(FIRST));
    assert!(scene.take((3, FIRST), 1, Some(&bytes))?.is_none());
    assert!(!scene.has_link(FIRST) && scene.has_link(SECOND));
    let reason = queue.ended().await;
    assert_eq!(reason, LinkCloseReason::Violation(Violation::Phase));
    Ok(())
}

#[tokio::test]
async fn an_unreadable_call_ends_the_link() -> TestResult {
    let mut scene = Scene::new()?;
    assert!(scene.take((1, FIRST), 1, Some(b"no call"))?.is_none());
    assert!(!scene.has_link(FIRST) && scene.has_link(SECOND));
    let reason = scene.first.ended().await;
    assert_eq!(reason, LinkCloseReason::Violation(Violation::Codec));
    Ok(())
}

#[tokio::test]
async fn a_call_for_which_there_was_no_memory_is_answered() -> TestResult {
    let mut scene = Scene::new()?;
    assert!(scene.take((2, SECOND), 8, None)?.is_none());
    assert_eq!(
        scene.second.take_objects()?,
        [(Kind::Return, 8, BUSY.encode()?)]
    );
    assert!(scene.has_link(SECOND));
    assert_eq!(scene.first.take_objects()?, []);
    Ok(())
}

#[tokio::test]
async fn an_answer_goes_back_over_the_link_of_its_call() -> TestResult {
    let mut scene = Scene::new()?;
    let answer = || refusal(&Failure::NotFound);
    let bytes = Failure::NotFound.encode()?;
    scene.coordinator.answer_call(LinkId::new(2), 5, answer());
    assert_eq!(scene.first.take_objects()?, []);
    assert_eq!(scene.second.take_objects()?, [(Kind::Return, 5, bytes)]);

    // The edge has a new link. It has answered the calls of the old one itself.
    let context = scene.fixture.context_mut()?;
    scene.coordinator.inbound(context, closed(2, SECOND));
    let (handle, mut queue) = link_queue(1 << 20);
    let again = established(3, SECOND, INCARNATION, handle);
    scene.coordinator.inbound(context, again);
    scene.coordinator.answer_call(LinkId::new(2), 6, answer());
    assert_eq!(queue.take_objects()?, []);
    assert_eq!(scene.second.take_objects()?, []);
    Ok(())
}

/// Adds as many sessions of one edge, without storing them.
fn crowd(scene: &mut Scene, edge: ServerId, count: u16) -> TestResult<Vec<UserId>> {
    let context = scene.fixture.context_mut()?;
    let users = (0..count).map(|number| {
        let nickname = format!("guest{number}");
        let mut seed = crate::test_support::remote_session_seed(context, edge, &nickname)?;
        let mut id = [100; 16];
        id[..2].copy_from_slice(&number.to_be_bytes());
        seed.user_id = UserId::from_bytes(id);
        seed.session_id = SessionId::from_bytes(id);
        let digits = format!("{number:0>16}").into_bytes().into_iter();
        let host: String = digits
            .map(|digit| char::from(digit + b'a' - b'0'))
            .collect();
        seed.public_cloak = PublicCloak::parse(&"a".repeat(10), &host)?;
        let user = seed.user_id;
        let plan = context.domain().plan_session_opened(seed)?;
        crate::test_support::apply_live_plan(context, plan)?;
        Ok(user)
    });
    users.collect()
}

fn notices(queue: &mut LinkQueue) -> TestResult<Vec<Notify>> {
    let objects = queue.take_objects()?.into_iter();
    objects
        .map(|(kind, id, object)| {
            assert_eq!((kind, id), (Kind::Notify, 0));
            Ok(Notify::decode(&object)?)
        })
        .collect()
}

#[tokio::test]
async fn every_edge_hears_of_its_own_clients() -> TestResult {
    let mut scene = Scene::new()?;
    let on_first = host_session(&mut scene.fixture, FIRST, "alice").await?;
    let on_second = host_session(&mut scene.fixture, SECOND, "bob").await?;
    let here = host_session(&mut scene.fixture, COORDINATOR, "carol").await?;
    let gone = UserId::from_bytes([9; 16]);
    let users = vec![here, on_second, gone, on_first];
    let context = scene.fixture.context_mut()?;
    let notice = b"news".as_slice().into();
    scene.coordinator.notify(context, users, &notice);
    for (queue, user) in [(&mut scene.first, on_first), (&mut scene.second, on_second)] {
        let heard = notices(queue)?;
        let expected = Notify {
            users: vec![user],
            notice: notice.to_vec(),
        };
        assert_eq!(heard, [expected]);
    }
    // Nobody would mean everybody.
    let context = scene.fixture.context_mut()?;
    scene.coordinator.notify(context, vec![here], &notice);
    assert_eq!(notices(&mut scene.first)?, []);
    Ok(())
}

#[tokio::test]
async fn a_notice_for_many_clients_has_parts() -> TestResult {
    let mut scene = Scene::new()?;
    let users = crowd(&mut scene, FIRST, 1_025)?;
    let context = scene.fixture.context_mut()?;
    let notice = b"news".as_slice().into();
    scene.coordinator.notify(context, users.clone(), &notice);
    let heard = notices(&mut scene.first)?;
    let sizes: Vec<_> = heard.iter().map(|part| part.users.len()).collect();
    assert_eq!(sizes, [1_024, 1]);
    let named: Vec<_> = heard.into_iter().flat_map(|part| part.users).collect();
    assert_eq!(named, users);
    Ok(())
}

/// A notice only saves time, so it does not take the last memory.
#[tokio::test]
async fn without_memory_an_edge_hears_only_that_something_has_changed() -> TestResult {
    let mut scene = Scene::new()?;
    let user = host_session(&mut scene.fixture, FIRST, "alice").await?;
    let context = scene.fixture.context_mut()?;
    let budget = context.backing_budget_for_test();
    let used = usize::try_from(budget.capacity() / 100 * 81 - budget.charged())?;
    let _most = context.backing_reservations().reserve(used)?;
    let notice = b"news".as_slice().into();
    scene.coordinator.notify(context, vec![user], &notice);
    let expected = Notify {
        users: Vec::new(),
        notice: Notice::Changed.encode()?,
    };
    assert_eq!(notices(&mut scene.first)?, [expected]);
    Ok(())
}
