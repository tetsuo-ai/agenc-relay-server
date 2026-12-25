#![forbid(unsafe_code)]

//! An incoming event is refused unless the edge is receiving, its header agrees with its carrier
//! and the replica generation, it follows the cursor, and there is room for it.

use super::*;
use crate::federation::edge::events::ReceivedEvent;
use crate::federation::link::INBOUND_QUEUE_ITEMS;
use crate::test_support::presence_event;

#[test]
fn an_event_is_refused_unless_the_edge_is_receiving() -> TestResult {
    for phase in [Phase::Down, Phase::Resuming, Phase::Snapshot] {
        let mut fixture = PrefixFixture::new()?;
        fixture.edge.phase = phase;
        let (descriptor, object) = ordinary_message(fixture.recipient, 0)?;
        let refused = events::receive(&mut fixture.edge, descriptor, &object, None);
        assert_eq!(refused, Err(Violation::Phase), "{phase:?}");
    }
    Ok(())
}

#[test]
fn an_event_whose_header_disagrees_with_its_carrier_or_generation_is_refused() -> TestResult {
    type Edit = fn(&mut agenc_relay_federation_wire::EventDescriptor);
    let edits: [(&str, Edit); 3] = [
        ("delivery sequence", |descriptor| {
            descriptor.delivery_sequence = 1
        }),
        ("event id", |descriptor| {
            descriptor.event_id = EventId::from_bytes([9; 16]);
        }),
        ("object id", |descriptor| {
            descriptor.object_id =
                agenc_relay_federation_wire::FederationHash32::from_bytes([9; 32]);
        }),
    ];
    for (name, edit) in edits {
        let mut fixture = PrefixFixture::new()?;
        let (mut descriptor, object) = ordinary_message(fixture.recipient, 0)?;
        edit(&mut descriptor);
        let refused = events::receive(&mut fixture.edge, descriptor, &object, None);
        assert_eq!(refused, Err(Violation::Consistency), "{name}");
    }
    let mut fixture = PrefixFixture::new()?;
    let (descriptor, object) = ordinary_message(fixture.recipient, 0)?;
    fixture.edge.replica.install(2, Vec::new())?;
    let refused = events::receive(&mut fixture.edge, descriptor, &object, None);
    assert_eq!(
        refused,
        Err(Violation::Consistency),
        "another projection generation"
    );
    Ok(())
}

#[tokio::test]
async fn an_event_that_skips_the_cursor_ends_the_link() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    fixture.receive(1)?;
    fixture.take_up()?;
    fixture.assert_link_failed()
}

#[test]
fn no_more_events_wait_than_the_link_holds() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let (_, object) = ordinary_message(fixture.recipient, 0)?;
    let mut budget = DecodeBudget::new(1 << 20, 4_096);
    let event = agenc_relay_federation_wire::SchemaObject::decode_exact(
        "FederationEvent",
        object.as_slice(),
        &mut budget,
    )?;
    let header = EventHeader::from_object(&event)?;
    for _ in 0..INBOUND_QUEUE_ITEMS {
        let waiting = ReceivedEvent {
            header,
            projected: presence_event(fixture.recipient)?,
            encoded_bytes: 64,
            _charge: None,
        };
        let waiting = arrivals::Arrival::Event(Box::new(waiting));
        assert_eq!(fixture.edge.arrivals.push(waiting), Ok(()));
    }
    let (descriptor, object) = ordinary_message(fixture.recipient, 0)?;
    let refused = events::receive(&mut fixture.edge, descriptor, &object, None);
    assert_eq!(refused, Err(Violation::Ceiling));
    assert_eq!(fixture.edge.arrivals.events().count(), INBOUND_QUEUE_ITEMS);
    Ok(())
}
