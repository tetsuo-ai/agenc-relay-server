#![forbid(unsafe_code)]
//! A presence change keeps its watchers and nicknames on the wire, up to the
//! largest one the coordinator sends.

use std::error::Error;

use agenc_relay_domain::federation::ProjectedEvent;
use agenc_relay_domain::{NicknameValue, PresenceChange};
use agenc_relay_federation_wire::{CodecError, DecodeBudget};
use agenc_relay_types::{FederationEventKind, UserId};

use crate::federation::codec::events::{event_arm_object, projected_event_of};

type TestResult = Result<(), Box<dyn Error>>;

fn watchers(count: u16) -> Vec<UserId> {
    (0..count)
        .map(|index| {
            let mut id = [0; 16];
            id[..2].copy_from_slice(&index.to_be_bytes());
            UserId::from_bytes(id)
        })
        .collect()
}

fn longest_nicknames(first: u32, count: u32) -> Result<Vec<NicknameValue>, Box<dyn Error>> {
    (first..first + count)
        .map(|index| Ok(NicknameValue::parse(&format!("n{index:031}"))?))
        .collect()
}

fn decode(event: &ProjectedEvent) -> Result<ProjectedEvent, CodecError> {
    projected_event_of(
        FederationEventKind::PresenceChanged,
        &event_arm_object(event)?,
        &mut DecodeBudget::new(1 << 20, 4_096),
    )
}

#[test]
fn a_presence_change_round_trips_up_to_its_largest_size() -> TestResult {
    let small = PresenceChange {
        watchers: watchers(1),
        offline: vec![NicknameValue::parse("Alice")?],
        online: Vec::new(),
    };
    let largest = PresenceChange {
        watchers: watchers(1_024),
        offline: longest_nicknames(0, 60)?,
        online: longest_nicknames(60, 40)?,
    };
    for change in [small, largest] {
        let event = ProjectedEvent::PresenceChanged(change);
        assert!(decode(&event)? == event, "the change differs on the wire");
    }
    Ok(())
}

#[test]
fn a_presence_change_without_watchers_or_with_too_many_is_refused() -> TestResult {
    for watchers in [Vec::new(), watchers(1_025)] {
        let event = ProjectedEvent::PresenceChanged(PresenceChange {
            watchers,
            offline: vec![NicknameValue::parse("Alice")?],
            online: Vec::new(),
        });
        assert!(event_arm_object(&event).is_err());
    }
    Ok(())
}
