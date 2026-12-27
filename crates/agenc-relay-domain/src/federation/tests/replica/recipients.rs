#![forbid(unsafe_code)]

//! The local sessions an event is for.

use super::*;
use std::collections::BTreeSet;

/// `alice` belongs to `#c7`; `bob` is logged in and does not.
fn replica() -> Result<(EdgeReplica, SessionRecord, SessionRecord), Box<dyn Error>> {
    let alice = session(1, LOCAL, None)?;
    let bob = session(2, LOCAL, Some((account_id(), Generation::new(2))))?;
    let mut entries = vec![
        ProjectionRecord::Session(alice.clone()),
        ProjectionRecord::Session(bob.clone()),
        ProjectionRecord::ChannelDetail(detail(7, 3)?),
        ProjectionRecord::Membership(membership(7, 1, 3)),
        ProjectionRecord::Account(AccountRecord {
            account_id: account_id(),
            account_session_generation: Generation::new(2),
            account_revision: revision(1),
        }),
    ];
    entries.sort_by_key(ProjectionRecord::key);
    let mut replica = EdgeReplica::new(LOCAL);
    replica.install(1, entries)?;
    Ok((replica, alice, bob))
}

#[test]
fn a_presence_change_is_for_the_watchers_it_names() -> TestResult {
    let (mut replica, alice, _bob) = replica()?;
    let remote = session(3, REMOTE, None)?;
    let change = |watchers| {
        Ok::<_, DomainError>(ProjectedEvent::PresenceChanged(crate::PresenceChange {
            watchers,
            offline: Vec::new(),
            online: vec![Nickname::parse("user3")?],
        }))
    };
    let outcome = replica.apply(&change(vec![alice.user_id])?, 4)?;
    assert_eq!(outcome.local_recipients, BTreeSet::from([alice.user_id]));
    assert!(outcome.upserted.is_empty() && outcome.removed.is_empty());
    assert_eq!(
        replica.apply(&change(vec![alice.user_id, remote.user_id])?, 4),
        Err(ReplicaError::UnknownEntity)
    );
    Ok(())
}

#[test]
fn whoever_shared_a_channel_with_a_session_hears_that_it_has_ended() -> TestResult {
    let (mut replica, alice, _bob) = replica()?;
    let hidden = ProjectedEvent::SessionHidden {
        source: source(&session(3, REMOTE, None)?),
        last_revision: revision(1),
        kind: SessionHideKind::ClientQuit,
        channels: vec![(ChannelInstanceId::from_bytes([7; 16]), revision(4))],
        reason: "left".to_owned(),
    };
    let outcome = replica.apply(&hidden, 4)?;
    assert_eq!(outcome.local_recipients, BTreeSet::from([alice.user_id]));
    Ok(())
}

#[test]
fn the_channel_hears_of_an_invitation_only_when_it_is_new() -> TestResult {
    for (created, recipients) in [(4, &[1, 2][..]), (3, &[2][..])] {
        let (mut replica, alice, bob) = replica()?;
        let account = crate::Principal::Account(account_id());
        let invited = ProjectedEvent::Invited {
            channel_id: ChannelInstanceId::from_bytes([7; 16]),
            invite_id: InviteId::from_bytes([3; 16]),
            resulting_revision: revision(created),
            local_projection: Some(invite_record(7, 3, account, created)),
            inviter: ActorView(Some(source(&alice))),
            named_target: source(&bob),
        };
        let outcome = replica.apply(&invited, 4)?;
        let expected: BTreeSet<UserId> = recipients
            .iter()
            .map(|n| UserId::from_bytes([*n; 16]))
            .collect();
        assert_eq!(outcome.local_recipients, expected, "created at {created}");
    }
    Ok(())
}
