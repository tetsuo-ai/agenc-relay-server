#![forbid(unsafe_code)]

//! Lines an edge gives only to the sessions that asked for them.

use agenc_relay_domain::federation::{
    ChannelDetailRecord, InviteRecord, MembershipRecord, ProjectionRecord, SessionRecord,
};
use agenc_relay_domain::{
    ChannelNameValue, DisplayNameValue, HistoryPolicy, NicknameValue, PersistencePolicy,
    PresenceChange, Principal, Visibility,
};
use agenc_relay_types::{InviteId, Revision, SessionId, UtcSecond};

use super::*;
use crate::test_support::negotiated_capabilities;

const ROOM: ChannelInstanceId = ChannelInstanceId::from_bytes([7; 16]);

fn user(n: u8) -> UserId {
    UserId::from_bytes([n; 16])
}

fn session(edge: &EdgeFederation, n: u8) -> TestResult<SessionRecord> {
    Ok(SessionRecord {
        session_id: SessionId::from_bytes([n; 16]),
        user_id: user(n),
        home_server_id: edge.config.server_id,
        session_revision: Revision::new(1)?,
        account: None,
        nickname: NicknameValue::parse(&format!("user{n}"))?,
        display_name: DisplayNameValue::prepare("User")?,
        public_cloak: agenc_relay_testkit::deterministic_cloak(n)?,
        account_label: None,
        user_mode_bits: 1,
        away: None,
    })
}

/// The event's lines for one session, each without its source.
fn told(
    edge: &EdgeFederation,
    event: &ProjectedEvent,
    recipient: UserId,
    capabilities: &[&str],
) -> TestResult<Vec<String>> {
    let capabilities = negotiated_capabilities(capabilities)?;
    let frames = frames_for(edge, event, recipient, Some(&capabilities), None)?;
    let lines = frames.iter().map(|frame| {
        let parameters: Vec<&str> = frame
            .middle()
            .iter()
            .map(String::as_str)
            .chain(frame.trailing())
            .collect();
        format!("{} {}", frame.command(), parameters.join(" "))
    });
    Ok(lines.collect())
}

#[test]
fn a_presence_change_is_told_only_with_the_capability() -> TestResult {
    let edge = edge();
    let event = ProjectedEvent::PresenceChanged(PresenceChange {
        watchers: vec![user(1)],
        offline: vec![NicknameValue::parse("Gone")?],
        online: vec![NicknameValue::parse("bob")?, NicknameValue::parse("Carol")?],
    });
    assert_eq!(
        told(&edge, &event, user(1), &["monitor"])?,
        ["731 * Gone", "730 * bob,Carol"]
    );
    assert!(told(&edge, &event, user(1), &["invite-notify"])?.is_empty());
    Ok(())
}

/// Sessions 1 to 4 belong to the channel; 5 is invited and 6 is another
/// session of the invited person's account.
#[test]
fn an_invitation_is_told_to_the_operators_who_asked() -> TestResult {
    let mut edge = edge();
    let mut records = vec![ProjectionRecord::ChannelDetail(ChannelDetailRecord {
        channel_id: ROOM,
        name: ChannelNameValue::parse("#room")?,
        channel_revision: Revision::new(2)?,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Ephemeral,
        simple_mode_bits: 4,
        history: HistoryPolicy::Off,
    })];
    for n in 1..=6 {
        records.push(ProjectionRecord::Session(session(&edge, n)?));
    }
    for (n, role) in [
        (1, Role::Owner),
        (2, Role::Operator),
        (3, Role::HalfOperator),
        (4, Role::Administrator),
    ] {
        records.push(ProjectionRecord::Membership(MembershipRecord {
            channel_id: ROOM,
            user_id: user(n),
            role,
            membership_revision: Revision::new(2)?,
            joined_at: UtcSecond::from_unix_seconds(1),
        }));
    }
    records.sort_by_key(ProjectionRecord::key);
    edge.replica.install(2, records)?;
    let invite_id = InviteId::from_bytes([8; 16]);
    let event = ProjectedEvent::Invited {
        channel_id: ROOM,
        invite_id,
        resulting_revision: Revision::new(3)?,
        local_projection: Some(InviteRecord {
            channel_id: ROOM,
            invite_id,
            target: Principal::Guest(user(5)),
            inviter_user_id: user(1),
            creation_revision: Revision::new(3)?,
            expires_at: UtcSecond::from_unix_seconds(600),
        }),
        inviter: session(&edge, 1)?.source_view(),
        named_target: session(&edge, 5)?.source_view(),
    };
    let asked = &["invite-notify"][..];
    for (recipient, capabilities, expected) in [
        (1, asked, Some("341 user1 user5 #room")),
        (2, asked, Some("INVITE user5 #room")),
        (3, asked, None),
        (4, &["monitor"], None),
        (4, asked, Some("INVITE user5 #room")),
        (5, &["monitor"], Some("INVITE user5 #room")),
        (6, asked, None),
    ] {
        assert_eq!(
            told(&edge, &event, user(recipient), capabilities)?,
            Vec::from_iter(expected.map(str::to_owned)),
            "session {recipient} with {capabilities:?}"
        );
    }
    Ok(())
}
