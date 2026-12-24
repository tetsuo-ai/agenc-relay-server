#![forbid(unsafe_code)]
//! A session's change keeps the channels it concerns on the wire, up to the
//! most channels one session joins.

use std::error::Error;

use agenc_relay_domain::NicknameValue;
use agenc_relay_domain::federation::{ProjectedEvent, SessionEventView, SourceView};
use agenc_relay_federation_wire::{CodecError, DecodeBudget};
use agenc_relay_types::{ChannelInstanceId, FederationEventKind, UserId};

use crate::federation::codec::events::{event_arm_object, projected_event_of};

type TestResult = Result<(), Box<dyn Error>>;

fn rename(channels: Vec<ChannelInstanceId>) -> Result<ProjectedEvent, Box<dyn Error>> {
    Ok(ProjectedEvent::NicknameChanged {
        old_nickname: NicknameValue::parse("alice")?,
        view: SessionEventView {
            source: SourceView {
                user_id: UserId::from_bytes([5; 16]),
                nickname: NicknameValue::parse("alice2")?,
                public_cloak: agenc_relay_testkit::deterministic_cloak(5)?,
                account_label: None,
            },
            home_projection: None,
            channels,
        },
    })
}

#[test]
fn a_session_change_round_trips_with_every_channel_it_names() -> TestResult {
    for count in [0, 1, 250] {
        let channels = (0..count).map(|id| ChannelInstanceId::from_bytes([id; 16]));
        let event = rename(channels.collect())?;
        let decoded = projected_event_of(
            FederationEventKind::NicknameChanged,
            &event_arm_object(&event)?,
            &mut DecodeBudget::new(1 << 16, 1_024),
        )?;
        assert!(decoded == event, "the change differs on the wire");
    }
    Ok(())
}

#[test]
fn a_session_change_with_unordered_channels_is_refused() -> TestResult {
    let channels = [2, 1].map(|id| ChannelInstanceId::from_bytes([id; 16]));
    assert!(matches!(
        event_arm_object(&rename(channels.to_vec())?),
        Err(CodecError::CrossReference)
    ));
    Ok(())
}
