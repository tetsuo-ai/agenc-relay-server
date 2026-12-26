//! The result of a request keeps its place between the events of its edge: after all that the
//! coordinator had for the edge when it carried the request out, and before all later ones.
#![forbid(unsafe_code)]

use super::declared_together::linked;
use super::edge_events::{Outbox, Sent};
use super::stepped_relay::SteppedRelay;
use super::*;

/// Sends lines to the edge until its link has no room. Returns their number.
pub(super) fn fill(relay: &mut SteppedRelay, edge: &Edge) -> TestResult<usize> {
    let line = FederationFrame::OriginReady {
        edge_server_id: edge.server_id,
        server_incarnation: edge.incarnation,
    };
    let context = relay.core.context_mut()?;
    let mut lines = 0;
    while edge.handle.has_room() {
        let (link, peer) = (edge.link, edge.server_id);
        assert!(relay.coordinator.send_frame(context, link, peer, &line));
        lines += 1;
    }
    Ok(lines)
}

/// A link has room for five hundred lines and gets the rest from the outbox.
#[tokio::test]
async fn a_result_that_waits_for_room_stays_between_the_events_around_it() -> TestResult {
    for before in [0, 100, 600, 1_000] {
        let mut outbox = Outbox::resumed_with_rows(1_000)?;
        outbox.deliver(0..before)?;
        outbox.send_result()?;
        outbox.deliver(before..1_000)?;
        let expected = (0..before)
            .map(Sent::Event)
            .chain([Sent::Result])
            .chain((before..1_000).map(Sent::Event));
        let sent = outbox.next_sent(1_001).await?;
        assert!(sent.into_iter().eq(expected), "{before}");
        assert_eq!(outbox.coordinator.counters().violations, 0);
    }
    Ok(())
}

/// The edge asks again over the next link, and gets the stored result.
#[tokio::test]
async fn a_result_that_waits_for_room_goes_with_its_link() -> TestResult {
    let mut outbox = Outbox::resumed_with_rows(1_000)?;
    outbox.deliver(0..1_000)?;
    outbox.send_result()?;
    outbox.reconnect()?;
    let sent = outbox.next_sent(1_000).await?;
    assert!(sent.into_iter().eq((0..1_000).map(Sent::Event)));
    outbox.deliver(1_000..1_001)?;
    assert_eq!(outbox.next_sent(1).await?, [Sent::Event(1_000)]);
    Ok(())
}

#[tokio::test]
async fn the_next_request_waits_until_the_result_of_the_last_has_left() -> TestResult {
    let (mut relay, mut edge) = SteppedRelay::start()?;
    linked(&mut relay, &mut edge).await?;
    let mut origin = Origin::new(61);
    let opened = async {
        declare(&mut edge, &mut origin, false).await?;
        open_session(&mut edge, &mut origin, "june", &mut Vec::new()).await
    };
    let (session, _) = relay.serve(opened).await?;

    // The link has room for the request, but no more for what comes of it.
    let first = said(session, "SETNAME :First");
    request(&mut edge, &mut origin, &first).await?;
    relay.take_in()?;
    let lines = fill(&mut relay, &edge)?;
    relay.store().await?;
    for _ in 0..lines {
        edge.next_wire_frame().await?;
    }
    origin.sequence += 1;
    let second = said(session, "SETNAME :Second");
    request(&mut edge, &mut origin, &second).await?;
    relay.take_in()?;
    assert!(!relay.core.context_mut()?.is_storing());

    let answered = async {
        let mut events = Vec::new();
        let mut names = Vec::new();
        for sequence in 0..2 {
            let answer = answer(&mut edge, &mut events).await?;
            assert_eq!(answer.header.replay_key.operation_sequence, sequence);
            for (_, event) in events.drain(..) {
                let ProjectedEvent::DisplayNameChanged { display_name, .. } = event else {
                    return Err("another event".into());
                };
                names.push((sequence, display_name.as_str().to_owned()));
            }
        }
        Ok(names)
    };
    let expected = [(0, "First".to_owned()), (1, "Second".to_owned())];
    assert_eq!(relay.serve(answered).await?, expected);
    Ok(())
}
