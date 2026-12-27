#![forbid(unsafe_code)]

//! What entries and events need, each on its own.

use super::*;

#[test]
fn a_snapshot_with_a_member_without_a_session_is_refused_and_the_copy_stays() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    replica.install(
        4,
        vec![
            ProjectionRecord::Session(alice.clone()),
            ProjectionRecord::ChannelDetail(detail(2, 3)?),
            ProjectionRecord::Membership(membership(2, 1, 3)),
        ],
    )?;
    assert_eq!(replica.entry_count(), 3);

    assert_eq!(
        replica.install(
            5,
            vec![
                ProjectionRecord::ChannelDetail(detail(2, 3)?),
                ProjectionRecord::Membership(membership(2, 1, 3)),
            ],
        ),
        Err(ReplicaError::DanglingReference)
    );
    assert_eq!(replica.projection_generation(), 4);
    assert_eq!(replica.entry_count(), 3);
    assert!(
        replica
            .membership(ChannelInstanceId::from_bytes([2; 16]), alice.user_id)
            .is_some()
    );
    Ok(())
}

#[test]
fn a_snapshot_with_an_invitation_without_its_channel_is_refused_and_the_copy_stays() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    replica.install(6, vec![ProjectionRecord::Session(alice.clone())])?;
    let hosted = crate::Principal::Guest(alice.user_id);

    assert_eq!(
        replica.install(
            7,
            vec![
                ProjectionRecord::Session(alice.clone()),
                ProjectionRecord::Invite(invite_record(7, 3, hosted, 2)),
            ],
        ),
        Err(ReplicaError::DanglingReference)
    );
    assert_eq!(replica.projection_generation(), 6);
    assert_eq!(replica.entry_count(), 1);
    Ok(())
}

#[test]
fn an_invitation_and_its_entry_are_the_same() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 1)?), 1)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(3, 1)?), 1)?;
    replica.keep();
    let hosted = crate::Principal::Guest(alice.user_id);
    let right = invited(invite_record(2, 4, hosted, 2), &alice, 2);
    let mut in_another_channel = right.clone();
    let mut another = right.clone();
    if let ProjectedEvent::Invited { channel_id, .. } = &mut in_another_channel {
        *channel_id = ChannelInstanceId::from_bytes([3; 16]);
    }
    if let ProjectedEvent::Invited { invite_id, .. } = &mut another {
        *invite_id = InviteId::from_bytes([5; 16]);
    }
    for wrong in [in_another_channel, another] {
        assert_eq!(replica.apply(&wrong, 2), Err(ReplicaError::InvalidRecord));
        replica.take_back();
    }
    replica.apply(&right, 2)?;
    assert_eq!(replica.invites.len(), 1);
    Ok(())
}

#[test]
fn a_direct_message_from_elsewhere_reaches_only_its_recipient() -> TestResult {
    use crate::federation::record::{DeliveredMessageRecord, DeliveryTarget};
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    let bob = session(2, REMOTE, None)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&bob, false)), 1)?;
    let message = |sender: &SessionRecord, target: DeliveryTarget| {
        ProjectedEvent::MessageDelivered(DeliveredMessageRecord {
            message_id: agenc_relay_types::MessageId::from_bytes([9; 16]),
            kind: crate::MessageKind::Privmsg,
            target,
            sender: source(sender),
            target_revision: revision(0),
            received_unix_milliseconds: 1,
            tags: Vec::new(),
            body: "hi".to_owned(),
        })
    };

    let to_alice = DeliveryTarget::User(alice.user_id, alice.nickname.clone());
    let outcome = replica.apply(&message(&bob, to_alice), 2)?;
    assert_eq!(
        outcome.local_recipients.into_iter().collect::<Vec<_>>(),
        vec![alice.user_id]
    );

    // Neither of the two is here.
    let remote_only = session(3, REMOTE, None)?;
    replica.apply(
        &ProjectedEvent::SessionVisible(view(&remote_only, false)),
        2,
    )?;
    let to_remote = DeliveryTarget::User(remote_only.user_id, remote_only.nickname.clone());
    let outcome = replica.apply(&message(&bob, to_remote), 2)?;
    assert!(outcome.local_recipients.into_iter().next().is_none());
    Ok(())
}
