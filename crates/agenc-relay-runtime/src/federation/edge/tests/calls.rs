#![forbid(unsafe_code)]

//! What clients of an edge ask for their encrypted conversations. The coordinator gets each request
//! as a call, and the client that asked gets the answer.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::framing::Kind;
use agenc_relay_conversations::service::{Call, Failure, Notice, Notify};

use super::*;
use crate::connection::{ClientRequest, Joined, ServiceObject};
use crate::conversations::BUSY;

const ALICE: UserId = UserId::from_bytes([1; 16]);
const BOB: UserId = UserId::from_bytes([2; 16]);

const fn asked(connection: u64, number: u32) -> ClientRequest {
    ClientRequest {
        generation: ConnectionGeneration::new(connection),
        number,
    }
}

/// The calls that are on their way to the coordinator.
fn calls(queue: &mut LinkQueue) -> TestResult<Vec<(u32, UserId, Vec<u8>)>> {
    let objects = queue.take_objects()?.into_iter();
    objects
        .map(|(kind, number, object)| {
            assert_eq!(kind, Kind::Call);
            let Call { user, request } = Call::decode(&object)?;
            Ok((number, user, request))
        })
        .collect()
}

/// An object from the coordinator. `None`: this relay had no memory for it.
fn object(kind: Kind, id: u32, bytes: Option<&[u8]>) -> LinkEvent {
    LinkEvent::Service(Joined {
        kind,
        id,
        object: bytes.map(|bytes| ServiceObject::new(bytes, None)),
    })
}

fn message(link: u64, event: LinkEvent) -> FederationInbound {
    FederationInbound {
        link: LinkId::new(link),
        peer: COORDINATOR,
        event,
        charge: None,
    }
}

/// What clients hear of their conversations.
#[derive(Debug, Eq, PartialEq)]
enum Heard {
    Answer(ClientRequest, Vec<u8>),
    Notice(Vec<UserId>, Vec<u8>),
}

fn heard(completions: Vec<EdgeCompletion>) -> Vec<Heard> {
    let heard = completions.into_iter().filter_map(|completion| {
        Some(match completion {
            EdgeCompletion::ServiceAnswered { request, answer } => {
                Heard::Answer(request, answer.bytes().to_vec())
            }
            EdgeCompletion::ServiceNotice { users, notice } => {
                Heard::Notice(users, notice.to_vec())
            }
            _ => return None,
        })
    });
    heard.collect()
}

fn unavailable(request: ClientRequest) -> TestResult<Heard> {
    Ok(Heard::Answer(request, Failure::Unavailable.encode()?))
}

fn everything_changed() -> TestResult<Heard> {
    Ok(Heard::Notice(Vec::new(), Notice::Changed.encode()?))
}

/// The coordinator's next object on the first link.
fn hear(edge: &mut EdgeFederation, context: &mut StateCoreContext, event: LinkEvent) -> Vec<Heard> {
    heard(edge.take_in(context, message(1, event)))
}

#[tokio::test]
async fn the_answer_goes_to_the_client_that_asked() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, mut queue) = synchronized_edge();
    edge.call(context, ALICE, asked(1, 5), b"for Alice")?;
    edge.call(context, BOB, asked(2, 9), b"for Bob")?;
    assert_eq!(
        calls(&mut queue)?,
        [
            (1, ALICE, b"for Alice".to_vec()),
            (2, BOB, b"for Bob".to_vec())
        ]
    );
    // The answers come in any order, and each only once.
    let to_bob = || object(Kind::Return, 2, Some(b"to Bob"));
    assert_eq!(
        hear(&mut edge, context, to_bob()),
        [Heard::Answer(asked(2, 9), b"to Bob".to_vec())]
    );
    assert_eq!(hear(&mut edge, context, to_bob()), []);
    let to_alice = object(Kind::Return, 1, Some(b"to Alice"));
    assert_eq!(
        hear(&mut edge, context, to_alice),
        [Heard::Answer(asked(1, 5), b"to Alice".to_vec())]
    );
    // The next request of a client has a new number.
    edge.call(context, ALICE, asked(1, 6), b"more")?;
    assert_eq!(calls(&mut queue)?, [(3, ALICE, b"more".to_vec())]);
    assert!(edge.live.is_some());
    Ok(())
}

#[tokio::test]
async fn an_edge_that_is_not_ready_asks_nothing() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, mut queue) = synchronized_edge();
    for phase in [
        Phase::Down,
        Phase::Origins,
        Phase::Resuming,
        Phase::Snapshot,
    ] {
        edge.phase = phase;
        let refused = edge.call(context, ALICE, asked(1, 1), b"early");
        assert_eq!(refused, Err(Failure::Unavailable), "{phase:?}");
    }
    assert_eq!(calls(&mut queue)?, []);
    edge.phase = Phase::Active;
    edge.live = None;
    let refused = edge.call(context, ALICE, asked(1, 1), b"late");
    assert_eq!(refused, Err(Failure::Unavailable));
    // None of them waits for an answer.
    assert_eq!(hear(&mut edge, context, LinkEvent::Closed), []);
    Ok(())
}

/// The memory of a call does not come back when a client leaves. So calls leave a share to others.
#[tokio::test]
async fn an_edge_without_memory_says_that_it_is_busy() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, mut queue) = synchronized_edge();
    let budget = context.backing_budget_for_test();
    let port = context.backing_reservations();
    let used = usize::try_from(budget.capacity() / 100 * 81 - budget.charged())?;
    let most = port.reserve(used)?;
    assert_eq!(
        edge.call(context, ALICE, asked(1, 1), b"no room"),
        Err(BUSY)
    );
    assert_eq!(calls(&mut queue)?, []);
    drop(most);
    edge.call(context, ALICE, asked(1, 2), b"room")?;
    let before = budget.charged();
    assert_eq!(calls(&mut queue)?, [(1, ALICE, b"room".to_vec())]);
    assert!(budget.charged() < before, "the call has left");
    Ok(())
}

/// An answer that comes later finds nobody, and does not go to another client.
#[tokio::test]
async fn a_client_that_has_gone_gets_no_answer() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, _queue) = synchronized_edge();
    for (number, user) in [(1, ALICE), (2, BOB)] {
        let generation = connect(&mut edge, context, number)?;
        edge.call(context, user, asked(generation.get(), 1), b"request")?;
    }
    edge.connection_closed(context, ConnectionGeneration::new(1), "gone");
    assert_eq!(
        hear(&mut edge, context, object(Kind::Return, 1, Some(b"late"))),
        []
    );
    assert_eq!(
        hear(&mut edge, context, object(Kind::Return, 2, Some(b"to Bob"))),
        [Heard::Answer(asked(2, 1), b"to Bob".to_vec())]
    );
    assert!(edge.live.is_some());
    Ok(())
}

/// The client cannot know whether its request was carried out. The edge does not repeat it.
#[tokio::test]
async fn open_requests_are_answered_when_the_link_ends() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, mut queue) = synchronized_edge();
    edge.call(context, ALICE, asked(1, 3), b"one")?;
    edge.call(context, BOB, asked(2, 4), b"two")?;
    assert_eq!(calls(&mut queue)?.len(), 2);
    assert_eq!(
        hear(&mut edge, context, LinkEvent::Closed),
        [unavailable(asked(1, 3))?, unavailable(asked(2, 4))?]
    );

    let (handle, mut queue) = link_queue(1 << 20);
    edge.live = Some(LiveLink {
        link: LinkId::new(2),
        handle,
        coordinator: COORDINATOR_DATABASE,
    });
    edge.phase = Phase::Active;
    assert_eq!(calls(&mut queue)?, []);
    edge.call(context, BOB, asked(2, 5), b"again")?;
    assert_eq!(calls(&mut queue)?, [(1, BOB, b"again".to_vec())]);
    // The old link had an answer to a call with this number, too.
    let answer = || object(Kind::Return, 1, Some(b"answer"));
    assert_eq!(hear(&mut edge, context, answer()), []);
    assert_eq!(
        heard(edge.take_in(context, message(2, answer()))),
        [Heard::Answer(asked(2, 5), b"answer".to_vec())]
    );
    Ok(())
}

#[tokio::test]
async fn what_an_edge_has_no_memory_for_is_not_passed_over_in_silence() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, _queue) = synchronized_edge();
    edge.call(context, ALICE, asked(1, 1), b"request")?;
    assert_eq!(
        hear(&mut edge, context, object(Kind::Return, 1, None)),
        [unavailable(asked(1, 1))?]
    );
    assert_eq!(
        hear(&mut edge, context, object(Kind::Notify, 0, None)),
        [everything_changed()?]
    );
    Ok(())
}

#[tokio::test]
async fn a_notice_is_for_the_clients_that_it_names() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, _queue) = synchronized_edge();
    for users in [vec![ALICE, BOB], Vec::new()] {
        let notify = Notify {
            users: users.clone(),
            notice: b"news".to_vec(),
        };
        let notify = notify.encode()?;
        // Clients stay connected while the edge fetches what it has missed.
        for phase in [Phase::Active, Phase::Resuming] {
            edge.phase = phase;
            assert_eq!(
                hear(&mut edge, context, object(Kind::Notify, 0, Some(&notify))),
                [Heard::Notice(users.clone(), b"news".to_vec())]
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_unreadable_notice_ends_the_link() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, queue) = synchronized_edge();
    let nothing = object(Kind::Notify, 0, Some(b"no notice"));
    assert_eq!(hear(&mut edge, context, nothing), []);
    assert!(edge.live.is_none());
    let reason = queue.ended().await;
    assert_eq!(reason, LinkCloseReason::Violation(Violation::Codec));
    Ok(())
}

/// Nobody told the clients what changed while there was no link.
#[tokio::test]
async fn an_edge_that_is_ready_again_tells_its_clients() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, _queue) = synchronized_edge();
    edge.phase = Phase::Origins;
    let ready = FederationFrame::OriginReady {
        edge_server_id: EDGE,
        server_incarnation: EDGE_INCARNATION,
    };
    assert_eq!(
        hear(&mut edge, context, LinkEvent::Frame(ready)),
        [everything_changed()?]
    );
    Ok(())
}
