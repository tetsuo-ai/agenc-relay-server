#![forbid(unsafe_code)]

//! A connection is known to the coordinator when the declaration that the link has carried is
//! acknowledged.

use agenc_relay_federation_wire::{FederationHash32, OriginDescriptor};
use agenc_relay_types::OriginId;

use super::request_refusals::{CONNECTION, command};
use super::*;

/// An active edge, its link, and the declaration of its one connection.
async fn declaring_edge(
    context: &mut StateCoreContext,
) -> TestResult<(EdgeFederation, LinkQueue, OriginDescriptor)> {
    let (mut edge, mut queue) = synchronized_edge();
    edge.connection_opened(context, CONNECTION);
    let frames = queued(&mut queue).await?;
    let [FederationFrame::OriginAdd { descriptor, .. }] = frames.as_slice() else {
        return Err("one declaration expected".into());
    };
    Ok((edge, queue, *descriptor))
}

/// Hands the edge the answer to a declaration. The result says whether the next line of the client
/// can run now.
fn acknowledge(
    edge: &mut EdgeFederation,
    context: &mut StateCoreContext,
    descriptor: OriginDescriptor,
    object_id: Option<FederationHash32>,
) -> Result<bool, Violation> {
    let answer = FederationFrame::OriginAck {
        edge_server_id: EDGE,
        server_incarnation: descriptor.server_incarnation,
        origin_id: descriptor.origin_id,
        generation: descriptor.generation,
        object_id,
    };
    edge.handle_frame(context, answer).map(|completions| {
        assert!(completions.iter().all(is_ready));
        !completions.is_empty()
    })
}

fn is_known(edge: &EdgeFederation) -> bool {
    let origin = edge.origins.get(&CONNECTION);
    origin.is_some_and(|origin| origin.is_acknowledged_over(edge.link()))
}

#[tokio::test]
async fn an_acknowledgement_must_name_what_the_link_has_carried() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, _queue, sent) = declaring_edge(context).await?;
    let exact = Some(sent.object_id);
    let other_generation = OriginDescriptor {
        generation: 1,
        ..sent
    };
    let other_incarnation = OriginDescriptor {
        server_incarnation: HUB_INCARNATION,
        ..sent
    };
    let other_object = Some(FederationHash32::from_bytes([99; 32]));
    for (name, descriptor, object_id, violation) in [
        ("object", sent, other_object, Violation::Origin),
        ("the answer to a deletion", sent, None, Violation::Origin),
        ("generation", other_generation, exact, Violation::Origin),
        (
            "incarnation",
            other_incarnation,
            exact,
            Violation::Misaddressed,
        ),
    ] {
        let refused = acknowledge(&mut edge, context, descriptor, object_id);
        assert_eq!(refused, Err(violation), "{name}");
        assert!(!is_known(&edge), "{name}");
    }
    for _ in 0..2 {
        assert_eq!(acknowledge(&mut edge, context, sent, exact), Ok(true));
        assert!(is_known(&edge));
    }
    Ok(())
}

#[tokio::test]
async fn an_answer_about_a_connection_that_has_closed_is_ignored() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, _queue, sent) = declaring_edge(context).await?;
    let stranger = OriginDescriptor {
        origin_id: OriginId::from_bytes([99; 16]),
        ..sent
    };
    let exact = Some(sent.object_id);
    assert_eq!(acknowledge(&mut edge, context, stranger, exact), Ok(false));
    edge.connection_closed(context, CONNECTION, "");
    for object_id in [exact, None] {
        assert_eq!(acknowledge(&mut edge, context, sent, object_id), Ok(false));
    }
    Ok(())
}

/// The client has its session before the coordinator has answered the first declaration. Its
/// commands wait for the answer to the second one, whose generation they name.
#[tokio::test]
async fn a_session_is_declared_once_its_connection_is_known() -> TestResult {
    let mut fixture = StateCoreFixture::new(varied_entropy())?;
    let context = fixture.context_mut()?;
    let (mut edge, mut queue, first) = declaring_edge(context).await?;
    let origin = edge.origins.get_mut(&CONNECTION).ok_or("origin")?;
    origin.session = Some((
        SessionId::from_bytes([41; 16]),
        UserId::from_bytes([42; 16]),
    ));
    origin.sequence = 3;
    edge.session_bound(CONNECTION);
    assert_eq!(queued(&mut queue).await?.len(), 0);
    assert!(edge.is_working(CONNECTION), "its commands wait");

    let known = acknowledge(&mut edge, context, first, Some(first.object_id));
    assert_eq!(known, Ok(false));
    let frames = queued(&mut queue).await?;
    let [FederationFrame::OriginUpdate { descriptor, .. }] = frames.as_slice() else {
        return Err("one update expected".into());
    };
    assert_eq!(descriptor.origin_id, first.origin_id);
    assert_eq!(descriptor.generation, 1);
    assert!(edge.is_working(CONNECTION), "its commands wait");

    let update = *descriptor;
    let known = acknowledge(&mut edge, context, update, Some(update.object_id));
    assert_eq!(known, Ok(true));
    assert!(!edge.is_working(CONNECTION));
    assert_eq!(command(&mut edge, context, "WHO #bridge")?, Ok(()));
    let frames = queued(&mut queue).await?;
    let [FederationFrame::Request { descriptor, .. }] = frames.as_slice() else {
        return Err("one request expected".into());
    };
    assert_eq!(descriptor.origin_id, first.origin_id);
    assert_eq!(descriptor.origin_generation, 1);
    assert_eq!(descriptor.operation_sequence, 0, "a new count begins");
    Ok(())
}
