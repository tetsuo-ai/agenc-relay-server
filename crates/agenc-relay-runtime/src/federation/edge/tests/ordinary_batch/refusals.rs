#![forbid(unsafe_code)]

//! Which events an edge refuses.

use super::*;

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

/// The coordinator would send it again over each link.
#[test]
fn an_event_that_is_not_what_its_line_says_is_followed_by_a_new_copy() -> TestResult {
    type Edit = fn(&mut agenc_relay_federation_wire::EventDescriptor);
    let edits: [(&str, Edit); 4] = [
        ("target", |descriptor| descriptor.target_server_id = HUB),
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
        fixture.edge.installed = Some(COORDINATOR_DATABASE);
        let (mut descriptor, object) = ordinary_message(fixture.recipient, 0)?;
        edit(&mut descriptor);
        let context = fixture.core.context_mut()?;
        let carrier = ObjectCarrier::Event(descriptor);
        let refused = fixture.edge.handle_object(context, carrier, object, None);
        assert_eq!(refused.err(), Some(Violation::Misaddressed), "{name}");
        assert_eq!(fixture.edge.installed, None, "{name}");
    }
    Ok(())
}

#[test]
fn an_event_for_another_network_or_edge_is_refused() -> TestResult {
    type Edit = fn(&mut EdgeConfig);
    let edits: [Edit; 2] = [
        |edge| edge.network_id = NetworkId::from_bytes([9; 32]),
        |edge| edge.server_id = ServerId::from_bytes([9; 16]),
    ];
    for edit in edits {
        let mut fixture = PrefixFixture::new()?;
        edit(&mut fixture.edge.config);
        let (descriptor, object) = ordinary_message(fixture.recipient, 0)?;
        let refused = events::receive(&mut fixture.edge, descriptor, &object, None);
        assert_eq!(refused, Err(Violation::Misaddressed));
    }
    Ok(())
}

#[test]
fn an_event_of_another_copy_is_refused() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    let (descriptor, object) = ordinary_message(fixture.recipient, 0)?;
    fixture.edge.replica.install(2, Vec::new())?;
    let refused = events::receive(&mut fixture.edge, descriptor, &object, None);
    assert_eq!(refused, Err(Violation::Consistency));
    Ok(())
}

#[tokio::test]
async fn an_event_that_does_not_follow_the_last_one_ends_the_link() -> TestResult {
    let mut fixture = PrefixFixture::new()?;
    fixture.receive(1)?;
    fixture.take_up()?;
    fixture.assert_link_failed()
}

/// The coordinator would send it again over each link.
#[test]
fn an_event_that_no_client_can_read_is_followed_by_a_new_copy() -> TestResult {
    for others in [0, 1] {
        let mut fixture = PrefixFixture::new()?;
        fixture.edge.installed = Some(COORDINATOR_DATABASE);
        for sequence in 0..=others {
            fixture.receive(sequence)?;
        }
        let mut arrived: Vec<_> = fixture.edge.arrivals.drain(usize::MAX).collect();
        let Some(arrivals::Arrival::Event(last)) = arrived.last_mut() else {
            return Err("expected an event".into());
        };
        let ProjectedEvent::MessageDelivered(message) = &mut last.projected else {
            return Err("expected a message".into());
        };
        message.body = "two\r\nlines".to_owned();
        for arrival in arrived {
            fixture.edge.arrivals.push(arrival);
        }
        fixture.take_up()?;
        fixture.assert_link_failed()?;
        assert_eq!(fixture.edge.installed, None, "behind {others} others");
    }
    Ok(())
}
