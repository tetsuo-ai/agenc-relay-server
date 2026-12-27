#![forbid(unsafe_code)]

//! What the copy of an edge accepts: a snapshot, an event, and its own rows after a restart.

use std::error::Error;

use agenc_relay_types::{
    AccountId, AccountLabel, AccountRandomId, ChannelInstanceId, ChannelMode, ChannelName,
    DisplayName, Generation, InviteId, ModeDirection, Nickname, Revision, ServerId, SessionId,
    UserId, UtcSecond,
};

use super::*;
use crate::federation::record::{
    AccountRecord, ActorView, ChannelDetailRecord, InviteRecord, MembershipRecord, MembershipView,
    ProjectedModeChange, ProjectionRecord, SessionEventView, SessionHideKind, SessionRecord,
    SourceView,
};
use crate::model::test_public_cloak;
use crate::{DomainError, Role};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const LOCAL: ServerId = ServerId::from_bytes([10; 16]);
const REMOTE: ServerId = ServerId::from_bytes([11; 16]);

#[path = "replica/durable_changes.rs"]
mod durable_changes;

#[path = "replica/recipients.rs"]
mod recipients;

#[path = "replica/reference_fences.rs"]
mod reference_fences;

fn revision(value: u64) -> Revision {
    Revision::new(value)
}

fn account_id() -> AccountId {
    AccountId::from_random(AccountRandomId::from_bytes([5; 16]))
}

fn session(
    n: u8,
    home: ServerId,
    account: Option<(AccountId, Generation)>,
) -> Result<SessionRecord, DomainError> {
    Ok(SessionRecord {
        session_id: SessionId::from_bytes([n; 16]),
        user_id: UserId::from_bytes([n; 16]),
        home_server_id: home,
        session_revision: revision(1),
        account,
        nickname: Nickname::parse(&format!("user{n}"))?,
        display_name: DisplayName::prepare("User")?,
        public_cloak: test_public_cloak(n)?,
        account_label: None,
        away: None,
    })
}

fn detail(n: u8, rev: u64) -> Result<ChannelDetailRecord, DomainError> {
    Ok(ChannelDetailRecord {
        channel_id: ChannelInstanceId::from_bytes([n; 16]),
        name: ChannelName::parse(&format!("#c{n}"))?,
        channel_revision: revision(rev),
        visibility: crate::Visibility::Listed,
        persistence: crate::PersistencePolicy::Ephemeral,
        simple_mode_bits: 4,
        history: crate::HistoryPolicy::Off,
    })
}

fn membership(channel: u8, user: u8, rev: u64) -> MembershipRecord {
    MembershipRecord {
        channel_id: ChannelInstanceId::from_bytes([channel; 16]),
        user_id: UserId::from_bytes([user; 16]),
        role: Role::Member,
        membership_revision: revision(rev),
        joined_at: UtcSecond::from_unix_seconds(1),
    }
}

fn view(record: &SessionRecord, home: bool) -> SessionEventView {
    SessionEventView {
        source: record.source_view(),
        home_projection: home.then(|| record.clone()),
        channels: Vec::new(),
    }
}

fn source(record: &SessionRecord) -> SourceView {
    record.source_view()
}

#[test]
fn a_snapshot_is_sorted_and_whole_and_has_only_sessions_of_this_edge() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    let entries = vec![
        ProjectionRecord::Session(alice.clone()),
        ProjectionRecord::ChannelDetail(detail(2, 3)?),
        ProjectionRecord::Membership(membership(2, 1, 3)),
    ];
    replica.install(7, entries.clone())?;
    assert_eq!(replica.projection_generation(), 7);
    assert_eq!(replica.entry_count(), 3);
    assert!(
        replica
            .membership(ChannelInstanceId::from_bytes([2; 16]), alice.user_id)
            .is_some()
    );

    let mut reordered = entries.clone();
    reordered.swap(0, 1);
    assert_eq!(
        replica.install(8, reordered),
        Err(ReplicaError::SnapshotOrder)
    );
    let twice = vec![
        ProjectionRecord::Session(alice.clone()),
        ProjectionRecord::Session(alice.clone()),
    ];
    assert_eq!(replica.install(8, twice), Err(ReplicaError::SnapshotOrder));
    assert_eq!(replica.projection_generation(), 7);

    let dangling = vec![ProjectionRecord::Membership(membership(2, 1, 3))];
    assert_eq!(
        replica.install(8, dangling),
        Err(ReplicaError::DanglingReference)
    );
    let orphan_detail = vec![ProjectionRecord::ChannelDetail(detail(2, 3)?)];
    assert_eq!(
        replica.install(8, orphan_detail),
        Err(ReplicaError::DanglingReference)
    );
    let remote = vec![ProjectionRecord::Session(session(1, REMOTE, None)?)];
    assert_eq!(replica.install(8, remote), Err(ReplicaError::WrongHome));
    let unreferenced_account = vec![ProjectionRecord::Account(AccountRecord {
        account_id: account_id(),
        account_session_generation: Generation::new(1),
        account_revision: revision(1),
    })];
    assert_eq!(
        replica.install(8, unreferenced_account),
        Err(ReplicaError::DanglingReference)
    );
    let account = Some((account_id(), Generation::new(2)));
    let authenticated = session(1, LOCAL, account)?;
    let mismatched = vec![
        ProjectionRecord::Session(authenticated.clone()),
        ProjectionRecord::Account(AccountRecord {
            account_id: account_id(),
            account_session_generation: Generation::new(1),
            account_revision: revision(1),
        }),
    ];
    assert_eq!(
        replica.install(8, mismatched),
        Err(ReplicaError::InvalidRecord)
    );
    let consistent = vec![
        ProjectionRecord::Session(authenticated),
        ProjectionRecord::Account(AccountRecord {
            account_id: account_id(),
            account_session_generation: Generation::new(2),
            account_revision: revision(1),
        }),
    ];
    replica.install(9, consistent)?;
    assert!(replica.accounts.contains_key(&account_id()));
    Ok(())
}

#[test]
fn an_event_that_does_not_fit_the_copy_is_refused() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    let bob = session(2, REMOTE, None)?;
    let channel = ChannelInstanceId::from_bytes([2; 16]);

    let outcome = replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    assert!(outcome.local_recipients.contains(&alice.user_id));
    assert_eq!(
        replica.apply(&ProjectedEvent::SessionVisible(view(&bob, true)), 1),
        Err(ReplicaError::WrongHome)
    );
    assert_eq!(
        replica.apply(&ProjectedEvent::SessionVisible(view(&alice, false)), 1),
        Err(ReplicaError::HomeSessionRevision)
    );
    replica.apply(&ProjectedEvent::SessionVisible(view(&bob, false)), 1)?;
    let mut elsewhere = view(&bob, false);
    elsewhere.channels = vec![channel];
    assert_eq!(
        replica.apply(&ProjectedEvent::AccountLabelChanged(elsewhere), 1),
        Err(ReplicaError::UnknownEntity)
    );

    let mut regressed = alice.clone();
    regressed.session_revision = revision(0);
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    let labelled = |record| ProjectedEvent::AccountLabelChanged(view(record, true));
    replica.apply(&labelled(&alice), 1)?;
    let mut newer = alice.clone();
    newer.session_revision = revision(5);
    replica.apply(&labelled(&newer), 5)?;
    assert_eq!(
        replica.apply(&labelled(&regressed), 6),
        Err(ReplicaError::Revision)
    );

    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 6)?), 6)?;
    assert_eq!(
        replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 6)?), 6),
        Err(ReplicaError::UnknownEntity)
    );
    let joined = ProjectedEvent::MemberJoined {
        view: MembershipView {
            membership: membership(2, 1, 6),
            source: source(&alice),
        },
        home_session_revision: Some(revision(6)),
        display_name: DisplayName::prepare("User")?,
    };
    replica.apply(&joined, 6)?;
    assert_eq!(replica.apply(&joined, 6), Err(ReplicaError::UnknownEntity));
    let remote_join = ProjectedEvent::MemberJoined {
        view: MembershipView {
            membership: membership(2, 2, 6),
            source: source(&bob),
        },
        home_session_revision: None,
        display_name: DisplayName::prepare("User")?,
    };
    let outcome = replica.apply(&remote_join, 6)?;
    assert!(outcome.local_recipients.contains(&alice.user_id));
    assert!(replica.membership(channel, bob.user_id).is_none());
    let wrong_home = ProjectedEvent::MemberJoined {
        view: MembershipView {
            membership: membership(2, 2, 6),
            source: source(&bob),
        },
        home_session_revision: Some(revision(6)),
        display_name: DisplayName::prepare("User")?,
    };
    assert_eq!(
        replica.apply(&wrong_home, 6),
        Err(ReplicaError::HomeSessionRevision)
    );

    let stale_part = ProjectedEvent::MemberParted {
        channel_id: channel,
        source: source(&bob),
        resulting_revision: revision(5),
        home_session_revision: None,
        reason: None,
    };
    assert_eq!(replica.apply(&stale_part, 7), Err(ReplicaError::Revision));
    let jumped = ProjectedEvent::MemberParted {
        channel_id: channel,
        source: source(&bob),
        resulting_revision: revision(8),
        home_session_revision: None,
        reason: None,
    };
    assert_eq!(replica.apply(&jumped, 7), Err(ReplicaError::Revision));
    let part = ProjectedEvent::MemberParted {
        channel_id: channel,
        source: source(&bob),
        resulting_revision: revision(7),
        home_session_revision: None,
        reason: None,
    };
    replica.apply(&part, 7)?;
    assert_eq!(
        replica
            .channel(channel)
            .map(|detail| detail.channel_revision),
        Some(revision(7))
    );

    let hidden_with_children = ProjectedEvent::ChannelHidden {
        channel_id: channel,
        last_revision: revision(7),
    };
    assert_eq!(
        replica.apply(&hidden_with_children, 8),
        Err(ReplicaError::ChildrenRemain)
    );
    let kicked = ProjectedEvent::Kicked {
        channel_id: channel,
        actor: crate::federation::record::ActorView(None),
        target: source(&alice),
        resulting_revision: revision(8),
        target_home_session_revision: Some(revision(8)),
        reason: Some("out".to_owned()),
    };
    let outcome = replica.apply(&kicked, 8)?;
    assert_eq!(
        outcome.removed,
        vec![ProjectionKey::Membership(channel, alice.user_id)]
    );
    let hidden = ProjectedEvent::ChannelHidden {
        channel_id: channel,
        last_revision: revision(8),
    };
    replica.apply(&hidden, 8)?;
    assert!(replica.channel(channel).is_none());
    assert_eq!(replica.apply(&hidden, 9), Err(ReplicaError::UnknownEntity));
    replica.validate(EntrySource::Snapshot)?;
    Ok(())
}

#[test]
fn nothing_is_left_when_the_last_session_has_gone() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let account = Some((account_id(), Generation::new(2)));
    let alice = session(1, LOCAL, account)?;
    let record = AccountRecord {
        account_id: account_id(),
        account_session_generation: Generation::new(2),
        account_revision: revision(1),
    };
    assert_eq!(
        replica.apply(&ProjectedEvent::AccountStateChanged(record), 1),
        Err(ReplicaError::DanglingReference)
    );
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    assert_eq!(
        replica.validate(EntrySource::Snapshot),
        Err(ReplicaError::DanglingReference)
    );
    replica.apply(&ProjectedEvent::AccountStateChanged(record), 1)?;
    replica.validate(EntrySource::Snapshot)?;
    let mut wrong_generation = alice.clone();
    wrong_generation.account = Some((account_id(), Generation::new(3)));
    assert_eq!(
        replica.apply(
            &ProjectedEvent::SessionVisible(view(&wrong_generation, true)),
            1
        ),
        Err(ReplicaError::InvalidRecord)
    );
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;

    let channel = ChannelInstanceId::from_bytes([2; 16]);
    let invite_id = InviteId::from_bytes([3; 16]);
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 2)?), 2)?;
    let invite = InviteRecord {
        channel_id: channel,
        invite_id,
        target: crate::Principal::Account(account_id()),
        inviter_user_id: UserId::from_bytes([9; 16]),
        creation_revision: revision(2),
        expires_at: UtcSecond::from_unix_seconds(600),
    };
    let invited = ProjectedEvent::Invited {
        channel_id: channel,
        invite_id,
        resulting_revision: revision(2),
        local_projection: Some(invite),
        inviter: ActorView(Some(source(&alice))),
        named_target: source(&alice),
    };
    let outcome = replica.apply(&invited, 2)?;
    assert!(outcome.local_recipients.contains(&alice.user_id));
    assert_eq!(replica.apply(&invited, 2), Err(ReplicaError::UnknownEntity));
    let transient = ProjectedEvent::Invited {
        channel_id: channel,
        invite_id: InviteId::from_bytes([4; 16]),
        resulting_revision: revision(2),
        local_projection: None,
        inviter: ActorView(Some(source(&alice))),
        named_target: source(&alice),
    };
    replica.apply(&transient, 2)?;
    assert!(replica.invites.contains_key(&(channel, invite_id)));

    let hidden = ProjectedEvent::SessionHidden {
        source: source(&alice),
        last_revision: revision(1),
        kind: SessionHideKind::ClientQuit,
        channels: Vec::new(),
        reason: "bye".to_owned(),
    };
    let outcome = replica.apply(&hidden, 3)?;
    assert!(
        outcome
            .removed
            .contains(&ProjectionKey::Session(alice.user_id))
    );
    assert!(
        outcome
            .removed
            .contains(&ProjectionKey::Account(account_id()))
    );
    assert!(!replica.accounts.contains_key(&account_id()));
    let removed = ProjectedEvent::InviteRemoved {
        channel_id: channel,
        invite_id,
        resulting_revision: revision(2),
        kind: crate::federation::record::InviteRemovalKind::ProjectionHidden,
    };
    replica.apply(&removed, 3)?;
    assert_eq!(replica.apply(&removed, 3), Err(ReplicaError::UnknownEntity));
    let hidden_channel = ProjectedEvent::ChannelHidden {
        channel_id: channel,
        last_revision: revision(2),
    };
    replica.apply(&hidden_channel, 3)?;
    assert_eq!(replica.entry_count(), 0);
    Ok(())
}

fn account_record(revision_value: u64) -> AccountRecord {
    AccountRecord {
        account_id: account_id(),
        account_session_generation: Generation::new(2),
        account_revision: revision(revision_value),
    }
}

fn invite_record(channel: u8, invite: u8, target: crate::Principal, rev: u64) -> InviteRecord {
    InviteRecord {
        channel_id: ChannelInstanceId::from_bytes([channel; 16]),
        invite_id: InviteId::from_bytes([invite; 16]),
        target,
        inviter_user_id: UserId::from_bytes([9; 16]),
        creation_revision: revision(rev),
        expires_at: UtcSecond::from_unix_seconds(600),
    }
}

fn invited(record: InviteRecord, inviter: &SessionRecord, rev: u64) -> ProjectedEvent {
    ProjectedEvent::Invited {
        channel_id: record.channel_id,
        invite_id: record.invite_id,
        resulting_revision: revision(rev),
        local_projection: Some(record),
        inviter: ActorView(Some(source(inviter))),
        named_target: source(inviter),
    }
}

#[test]
fn a_snapshot_has_no_invitation_for_somebody_without_a_session_here() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let account = Some((account_id(), Generation::new(2)));
    let alice = session(1, LOCAL, account)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::AccountStateChanged(account_record(1)), 1)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 1)?), 1)?;
    let target = crate::Principal::Account(account_id());
    replica.apply(&invited(invite_record(2, 3, target, 2), &alice, 2), 2)?;
    replica.validate(EntrySource::Snapshot)?;
    let hidden = ProjectedEvent::SessionHidden {
        source: source(&alice),
        last_revision: revision(1),
        kind: SessionHideKind::ClientQuit,
        channels: Vec::new(),
        reason: String::new(),
    };
    replica.apply(&hidden, 3)?;
    assert!(!replica.accounts.contains_key(&account_id()));
    assert_eq!(
        replica.validate(EntrySource::Snapshot),
        Err(ReplicaError::DanglingReference)
    );
    Ok(())
}

#[test]
fn a_channel_with_an_invitation_cannot_be_hidden() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 1)?), 1)?;
    let target = crate::Principal::Guest(alice.user_id);
    replica.apply(&invited(invite_record(2, 3, target, 2), &alice, 2), 2)?;
    let hidden = ProjectedEvent::ChannelHidden {
        channel_id: ChannelInstanceId::from_bytes([2; 16]),
        last_revision: revision(2),
    };
    assert_eq!(replica.apply(&hidden, 3), Err(ReplicaError::ChildrenRemain));
    Ok(())
}

#[test]
fn a_channel_keeps_its_revision_when_an_invitation_only_leaves_the_edge() -> TestResult {
    let alice = session(1, LOCAL, None)?;
    let invite = invite_record(2, 3, crate::Principal::Guest(alice.user_id), 2);
    for (kind, expected) in [
        (InviteRemovalKind::ProjectionHidden, 2),
        (InviteRemovalKind::Consumed, 3),
        (InviteRemovalKind::Expired, 3),
    ] {
        let mut replica = EdgeReplica::new(LOCAL);
        replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
        replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 1)?), 1)?;
        replica.apply(&invited(invite, &alice, 2), 2)?;
        let removed = ProjectedEvent::InviteRemoved {
            channel_id: invite.channel_id,
            invite_id: invite.invite_id,
            resulting_revision: revision(3),
            kind,
        };
        replica.apply(&removed, 3)?;
        let channel = replica.channel(invite.channel_id);
        assert_eq!(
            channel.map(|channel| channel.channel_revision),
            Some(revision(expected)),
            "{kind:?}"
        );
    }
    Ok(())
}

#[test]
fn a_changed_topic_reaches_the_members() -> TestResult {
    let (mut replica, alice, channel) = member()?;
    let topic = ProjectedEvent::TopicChanged {
        channel_id: channel,
        resulting_revision: revision(3),
        actor: source(&alice),
        topic: None,
    };
    let outcome = replica.apply(&topic, 3)?;
    assert!(outcome.local_recipients.contains(&alice.user_id));
    Ok(())
}

/// A session of this edge that is a member of a channel.
fn member() -> TestResult<(EdgeReplica, SessionRecord, ChannelInstanceId)> {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 1)?), 1)?;
    let joined = ProjectedEvent::MemberJoined {
        view: MembershipView {
            membership: membership(2, 1, 2),
            source: source(&alice),
        },
        home_session_revision: Some(revision(2)),
        display_name: DisplayName::prepare("User")?,
    };
    replica.apply(&joined, 2)?;
    Ok((replica, alice, ChannelInstanceId::from_bytes([2; 16])))
}

/// The revision at which a member joined decides which messages of the past it may read, so a new
/// role does not move it.
#[test]
fn a_new_role_that_moves_the_join_revision_or_time_is_refused() -> TestResult {
    let (mut replica, alice, channel) = member()?;
    let new_role = |membership| ProjectedEvent::ChannelModesChanged {
        channel_id: channel,
        resulting_revision: revision(3),
        actor: ActorView(None),
        changes: vec![ProjectedModeChange::Prefix {
            direction: ModeDirection::Add,
            mode: ChannelMode::Operator,
            view: MembershipView {
                membership,
                source: source(&alice),
            },
        }],
    };
    let promoted = MembershipRecord {
        role: Role::Operator,
        ..membership(2, 1, 2)
    };
    for moved in [
        MembershipRecord {
            membership_revision: revision(1),
            ..promoted
        },
        MembershipRecord {
            membership_revision: revision(3),
            ..promoted
        },
        MembershipRecord {
            joined_at: UtcSecond::from_unix_seconds(2),
            ..promoted
        },
    ] {
        assert_eq!(
            replica.clone().apply(&new_role(moved), 3),
            Err(ReplicaError::InvalidRecord)
        );
    }
    let outcome = replica.apply(&new_role(promoted), 3)?;
    assert!(
        outcome
            .upserted
            .contains(&ProjectionKey::Membership(channel, alice.user_id))
    );
    assert_eq!(replica.membership(channel, alice.user_id), Some(&promoted));
    Ok(())
}

#[test]
fn an_invitation_is_for_a_channel_and_a_person_of_this_edge() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    let bob = session(2, REMOTE, None)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 1)?), 1)?;
    let guest = crate::Principal::Guest(alice.user_id);
    let outcome = replica.apply(&invited(invite_record(2, 3, guest, 2), &bob, 2), 2)?;
    assert!(!outcome.local_recipients.contains(&bob.user_id));
    assert!(outcome.local_recipients.contains(&alice.user_id));
    let unknown_channel = invited(invite_record(7, 4, guest, 3), &alice, 3);
    assert_eq!(
        replica.apply(&unknown_channel, 3),
        Err(ReplicaError::UnknownEntity)
    );
    let unhosted = crate::Principal::Account(account_id());
    let unhosted_target = invited(invite_record(2, 4, unhosted, 3), &alice, 3);
    assert_eq!(
        replica.apply(&unhosted_target, 3),
        Err(ReplicaError::DanglingReference)
    );
    Ok(())
}

#[test]
fn a_message_names_the_revision_of_its_channel_and_reaches_only_people_of_this_edge() -> TestResult
{
    use crate::federation::record::{DeliveredMessageRecord, DeliveryTarget};
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    let bob = session(2, REMOTE, None)?;
    let channel = ChannelInstanceId::from_bytes([2; 16]);
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 3)?), 3)?;
    let message = |target: DeliveryTarget, target_revision: u64| {
        ProjectedEvent::MessageDelivered(DeliveredMessageRecord {
            message_id: agenc_relay_types::MessageId::from_bytes([8; 16]),
            kind: crate::MessageKind::Privmsg,
            target,
            sender: source(&alice),
            target_revision: revision(target_revision),
            received_unix_milliseconds: 1,
            tags: Vec::new(),
            body: "hi".to_owned(),
        })
    };
    assert_eq!(
        replica.apply(&message(DeliveryTarget::Channel(channel), 2), 4),
        Err(ReplicaError::Revision)
    );
    let to_bob = DeliveryTarget::User(bob.user_id, bob.nickname.clone());
    let outcome = replica.apply(&message(to_bob, 3), 4)?;
    assert_eq!(
        outcome.local_recipients.into_iter().collect::<Vec<_>>(),
        vec![alice.user_id]
    );
    Ok(())
}

#[test]
fn a_changed_channel_has_the_revision_of_the_change() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 3)?), 3)?;
    // The second change is older than what the copy has.
    for (carried, change) in [(2, 4), (2, 2), (4, 5)] {
        assert_eq!(
            replica.apply(
                &ProjectedEvent::ChannelPolicyChanged(detail(2, carried)?),
                change
            ),
            Err(ReplicaError::Revision)
        );
    }
    replica.apply(&ProjectedEvent::ChannelPolicyChanged(detail(2, 5)?), 5)?;
    assert_eq!(
        replica
            .channel(ChannelInstanceId::from_bytes([2; 16]))
            .map(|d| d.channel_revision),
        Some(revision(5))
    );
    Ok(())
}

#[test]
fn an_account_never_goes_back_to_an_older_revision() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let account = Some((account_id(), Generation::new(2)));
    let alice = session(1, LOCAL, account)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::AccountStateChanged(account_record(1)), 1)?;
    replica.apply(&ProjectedEvent::AccountStateChanged(account_record(1)), 2)?;
    replica.apply(&ProjectedEvent::AccountStateChanged(account_record(3)), 3)?;
    assert_eq!(
        replica.apply(&ProjectedEvent::AccountStateChanged(account_record(2)), 4),
        Err(ReplicaError::Revision)
    );
    assert_eq!(
        replica
            .accounts
            .get(&account_id())
            .map(|record| record.account_revision),
        Some(revision(3))
    );
    Ok(())
}

#[test]
fn the_modes_of_a_channel_go_together_with_its_visibility() -> TestResult {
    use crate::Visibility::{Listed, Secret, Unlisted};
    // An entry comes in a snapshot, with the channel, and with a change of it.
    let take_in = |bits, visibility| -> TestResult<[Result<(), ReplicaError>; 3]> {
        let mut channel = detail(2, 3)?;
        channel.simple_mode_bits = bits;
        channel.visibility = visibility;
        let entries = vec![
            ProjectionRecord::Session(session(1, LOCAL, None)?),
            ProjectionRecord::ChannelDetail(channel.clone()),
            ProjectionRecord::Membership(membership(2, 1, 3)),
        ];
        let mut replica = EdgeReplica::new(LOCAL);
        let installed = replica.clone().install(1, entries);
        let visible = replica
            .clone()
            .apply(&ProjectedEvent::ChannelVisible(channel.clone()), 3);
        replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 1)?), 1)?;
        let changed = replica.apply(&ProjectedEvent::ChannelPolicyChanged(channel), 3);
        Ok([installed, visible.map(|_| ()), changed.map(|_| ())])
    };
    for (bits, visibility) in [
        (0b00_0100, Listed),
        (0b00_1100, Unlisted),
        (0b01_0100, Secret),
        (0b10_0111, Listed),
    ] {
        assert_eq!(take_in(bits, visibility)?, [Ok(()); 3], "{bits:b}");
    }
    for (bits, visibility) in [
        // Without `n`, with an unknown mode, and with `p` and `s` at once.
        (0b00_0000, Listed),
        (0b100_0100, Listed),
        (0b01_1100, Secret),
        (0b00_1100, Listed),
        (0b01_0100, Unlisted),
        (0b00_0100, Secret),
    ] {
        assert_eq!(
            take_in(bits, visibility)?,
            [Err(ReplicaError::InvalidRecord); 3],
            "{bits:b}"
        );
    }
    Ok(())
}

#[test]
fn an_account_goes_with_its_last_session() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let account = Some((account_id(), Generation::new(2)));
    let alice = session(1, LOCAL, account)?;
    let bob = session(2, LOCAL, account)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&bob, true)), 1)?;
    replica.apply(&ProjectedEvent::AccountStateChanged(account_record(1)), 1)?;
    let hidden = |session: &SessionRecord| ProjectedEvent::SessionHidden {
        source: source(session),
        last_revision: revision(1),
        kind: SessionHideKind::TransportLost,
        channels: Vec::new(),
        reason: String::new(),
    };
    // Bob still has the account, so it stays when alice goes.
    let outcome = replica.apply(&hidden(&alice), 2)?;
    assert_eq!(outcome.removed, vec![ProjectionKey::Session(alice.user_id)]);
    assert!(replica.accounts.contains_key(&account_id()));
    let outcome = replica.apply(&hidden(&bob), 3)?;
    assert_eq!(
        outcome.removed,
        vec![
            ProjectionKey::Session(bob.user_id),
            ProjectionKey::Account(account_id())
        ]
    );
    assert_eq!(replica.entry_count(), 0);
    Ok(())
}

#[test]
fn a_new_session_has_the_generation_of_its_account() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, Some((account_id(), Generation::new(2))))?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    replica.apply(&ProjectedEvent::AccountStateChanged(account_record(1)), 1)?;
    for (generation, expected) in [(1, false), (3, false), (2, true)] {
        let bob = session(2, LOCAL, Some((account_id(), Generation::new(generation))))?;
        let visible = replica.apply(&ProjectedEvent::SessionVisible(view(&bob, true)), 2);
        assert_eq!(visible.is_ok(), expected, "generation {generation}");
    }
    Ok(())
}

#[test]
fn a_session_keeps_the_account_with_which_it_became_visible() -> TestResult {
    let account = Some((account_id(), Generation::new(2)));
    let other = Some((
        AccountId::from_random(AccountRandomId::from_bytes([6; 16])),
        Generation::new(2),
    ));
    let newer_generation = Some((account_id(), Generation::new(3)));
    for (held, named) in [
        (account, None),
        (account, other),
        (account, newer_generation),
        (None, account),
    ] {
        let alice = session(1, LOCAL, held)?;
        let mut replica = EdgeReplica::new(LOCAL);
        replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
        let before = replica.clone();
        let mut changed = alice.clone();
        changed.session_revision = revision(2);
        // The same account is accepted, so only the account decides.
        replica
            .clone()
            .apply(&ProjectedEvent::SessionVisible(view(&changed, true)), 2)?;
        changed.account = named;
        assert_eq!(
            replica.apply(&ProjectedEvent::SessionVisible(view(&changed, true)), 2),
            Err(ReplicaError::InvalidRecord)
        );
        assert!(replica == before);
    }
    Ok(())
}

#[test]
fn a_home_projection_says_the_same_as_the_source() -> TestResult {
    let account = Some((account_id(), Generation::new(2)));
    let mut alice = session(1, LOCAL, account)?;
    alice.account_label = Some(AccountLabel::parse("alice")?);
    let install = |source| {
        let view = SessionEventView {
            source,
            home_projection: Some(alice.clone()),
            channels: Vec::new(),
        };
        EdgeReplica::new(LOCAL).apply(&ProjectedEvent::SessionVisible(view), 1)
    };
    install(alice.source_view())?;

    let others = [
        SourceView {
            user_id: UserId::from_bytes([2; 16]),
            ..alice.source_view()
        },
        SourceView {
            nickname: Nickname::parse("somebody")?,
            ..alice.source_view()
        },
        SourceView {
            public_cloak: test_public_cloak(2)?,
            ..alice.source_view()
        },
        SourceView {
            account_label: None,
            ..alice.source_view()
        },
    ];
    for (number, source) in others.into_iter().enumerate() {
        assert_eq!(
            install(source),
            Err(ReplicaError::InvalidRecord),
            "{number}"
        );
    }
    Ok(())
}

#[test]
fn a_session_that_ends_names_all_of_its_channels() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    replica.apply(&ProjectedEvent::SessionVisible(view(&alice, true)), 1)?;
    for channel in [2, 3] {
        replica.apply(&ProjectedEvent::ChannelVisible(detail(channel, 1)?), 1)?;
        let joined = ProjectedEvent::MemberJoined {
            view: MembershipView {
                membership: membership(channel, 1, 2),
                source: source(&alice),
            },
            home_session_revision: Some(revision(2)),
            display_name: DisplayName::prepare("User")?,
        };
        replica.apply(&joined, 2)?;
    }
    replica.keep();
    let hidden = |channels: &[u8]| ProjectedEvent::SessionHidden {
        source: source(&alice),
        last_revision: revision(2),
        kind: SessionHideKind::ClientQuit,
        channels: channels
            .iter()
            .map(|n| (ChannelInstanceId::from_bytes([*n; 16]), revision(3)))
            .collect(),
        reason: String::new(),
    };
    assert_eq!(
        replica.apply(&hidden(&[2]), 3),
        Err(ReplicaError::DanglingReference)
    );
    replica.take_back();
    replica.apply(&hidden(&[2, 3]), 3)?;
    assert!(replica.session(alice.user_id).is_none());
    Ok(())
}

#[test]
fn the_revision_in_an_event_is_that_of_the_channel_or_of_the_change() -> TestResult {
    let mut replica = EdgeReplica::new(LOCAL);
    let alice = session(1, LOCAL, None)?;
    let mut ahead = alice.clone();
    ahead.session_revision = revision(5);
    replica.apply(&ProjectedEvent::SessionVisible(view(&ahead, true)), 5)?;
    replica.apply(&ProjectedEvent::ChannelVisible(detail(2, 5)?), 5)?;
    let channel = ChannelInstanceId::from_bytes([2; 16]);
    let hidden = ProjectedEvent::ChannelHidden {
        channel_id: channel,
        last_revision: revision(6),
    };
    assert_eq!(replica.apply(&hidden, 7), Err(ReplicaError::Revision));
    let display_name = DisplayName::prepare("User")?;
    let joined = |membership_revision: u64, home: Option<u64>| ProjectedEvent::MemberJoined {
        view: MembershipView {
            membership: membership(2, 1, membership_revision),
            source: source(&alice),
        },
        home_session_revision: home.map(revision),
        display_name: display_name.clone(),
    };
    replica.apply(&joined(5, Some(7)), 7)?;
    assert_eq!(
        replica
            .channel(channel)
            .map(|detail| detail.channel_revision),
        Some(revision(5))
    );
    // The revision of a session is always that of the change.
    assert_eq!(
        replica.apply(&joined(8, Some(4)), 8),
        Err(ReplicaError::HomeSessionRevision)
    );
    assert_eq!(
        replica.apply(&joined(8, Some(9)), 8),
        Err(ReplicaError::HomeSessionRevision)
    );
    Ok(())
}

#[test]
fn an_older_change_moves_no_revision_back() -> TestResult {
    let alice = SessionRecord {
        session_revision: revision(5),
        ..session(1, LOCAL, None)?
    };
    let left = ProjectedEvent::MemberParted {
        channel_id: ChannelInstanceId::from_bytes([2; 16]),
        source: source(&alice),
        resulting_revision: revision(4),
        home_session_revision: Some(revision(4)),
        reason: None,
    };
    for (channel_revision, refused) in [
        (5, ReplicaError::Revision),
        (3, ReplicaError::HomeSessionRevision),
    ] {
        let mut replica = EdgeReplica::new(LOCAL);
        let entries = vec![
            ProjectionRecord::Session(alice.clone()),
            ProjectionRecord::ChannelDetail(detail(2, channel_revision)?),
            ProjectionRecord::Membership(membership(2, 1, 3)),
        ];
        replica.install(1, entries)?;
        assert_eq!(replica.apply(&left, 4), Err(refused));
    }
    Ok(())
}

#[test]
fn a_role_change_names_the_channel_and_a_mask_changes_no_entry() -> TestResult {
    let (mut replica, alice, channel) = member()?;
    let bob = session(2, REMOTE, None)?;
    let prefix = |channel_byte: u8, user: u8, who: &SessionRecord| ProjectedModeChange::Prefix {
        direction: ModeDirection::Add,
        mode: ChannelMode::Owner,
        view: MembershipView {
            membership: membership(channel_byte, user, 2),
            source: source(who),
        },
    };
    let ban = ProjectedModeChange::List {
        direction: ModeDirection::Add,
        mode: ChannelMode::Ban,
        mask: "$n:blocked".to_owned(),
    };
    let changed =
        |rev: u64, changes: Vec<ProjectedModeChange>| ProjectedEvent::ChannelModesChanged {
            channel_id: channel,
            resulting_revision: revision(rev),
            actor: crate::federation::record::ActorView(None),
            changes,
        };
    assert_eq!(
        replica.apply(&changed(3, vec![prefix(3, 1, &alice)]), 3),
        Err(ReplicaError::InvalidRecord)
    );
    let outcome = replica.apply(
        &changed(3, vec![prefix(2, 1, &alice), prefix(2, 2, &bob), ban]),
        3,
    )?;
    assert_eq!(
        outcome.upserted,
        vec![
            ProjectionKey::ChannelDetail(channel),
            ProjectionKey::Membership(channel, alice.user_id),
        ]
    );
    assert!(replica.membership(channel, bob.user_id).is_none());
    Ok(())
}

/// An edge can stop between `ChannelVisible` and `MemberJoined`, or between the end of the last
/// membership and `ChannelHidden`.
#[test]
fn only_own_rows_can_have_a_channel_without_members_and_invitations() -> TestResult {
    let alice = session(1, LOCAL, None)?;
    let mut entries = vec![ProjectionRecord::Session(alice.clone())];
    entries.push(ProjectionRecord::ChannelDetail(detail(2, 1)?));
    // Nobody is in this one.
    entries.push(ProjectionRecord::ChannelDetail(detail(3, 1)?));
    entries.push(ProjectionRecord::Membership(membership(2, 1, 1)));
    entries.sort_by_key(ProjectionRecord::key);

    let mut snapshot = EdgeReplica::new(LOCAL);
    assert_eq!(
        snapshot.install(7, entries.clone()),
        Err(ReplicaError::DanglingReference)
    );
    let mut recovered = EdgeReplica::new(LOCAL);
    recovered.install_recovered(7, entries.clone())?;
    assert_eq!(recovered.projection_generation(), 7);
    assert_eq!(recovered.entry_count(), entries.len());

    // A membership needs its channel in both cases.
    let mut dangling = entries.clone();
    dangling.push(ProjectionRecord::Membership(membership(9, 1, 1)));
    dangling.sort_by_key(ProjectionRecord::key);
    assert_eq!(
        EdgeReplica::new(LOCAL).install(7, dangling.clone()),
        Err(ReplicaError::DanglingReference)
    );
    assert_eq!(
        EdgeReplica::new(LOCAL).install_recovered(7, dangling),
        Err(ReplicaError::DanglingReference)
    );

    // It needs its session, too.
    let mut orphan_member = entries.clone();
    orphan_member.push(ProjectionRecord::Membership(membership(2, 8, 1)));
    orphan_member.sort_by_key(ProjectionRecord::key);
    assert_eq!(
        EdgeReplica::new(LOCAL).install_recovered(7, orphan_member),
        Err(ReplicaError::DanglingReference)
    );

    // An account goes in the same event as its last session.
    let mut orphan_account = entries;
    orphan_account.push(ProjectionRecord::Account(account_record(1)));
    orphan_account.sort_by_key(ProjectionRecord::key);
    assert_eq!(
        EdgeReplica::new(LOCAL).install_recovered(7, orphan_account),
        Err(ReplicaError::DanglingReference)
    );
    Ok(())
}

#[test]
fn only_own_rows_can_have_a_session_without_its_account_or_an_invitation_without_a_session()
-> TestResult {
    let account = Some((account_id(), Generation::new(2)));
    let alice = session(1, LOCAL, account)?;
    let target = crate::Principal::Account(account_id());

    // Between `SessionVisible` and `AccountStateChanged`.
    let opened = vec![ProjectionRecord::Session(alice.clone())];
    // Between `SessionHidden` and `InviteRemoved`.
    let mut closed = vec![
        ProjectionRecord::ChannelDetail(detail(2, 2)?),
        ProjectionRecord::Invite(invite_record(2, 3, target, 2)),
    ];
    closed.sort_by_key(ProjectionRecord::key);
    for entries in [opened, closed] {
        assert_eq!(
            EdgeReplica::new(LOCAL).install(7, entries.clone()),
            Err(ReplicaError::DanglingReference)
        );
        let mut recovered = EdgeReplica::new(LOCAL);
        recovered.install_recovered(7, entries.clone())?;
        assert!(recovered.entries().collect::<Vec<_>>() == entries);
    }

    // An account with another session generation is wrong. It does not only come late.
    let mut newer = account_record(1);
    newer.account_session_generation = Generation::new(3);
    assert_eq!(
        EdgeReplica::new(LOCAL).install_recovered(
            7,
            vec![
                ProjectionRecord::Session(alice),
                ProjectionRecord::Account(newer)
            ]
        ),
        Err(ReplicaError::InvalidRecord)
    );
    // An invitation still needs its channel.
    assert_eq!(
        EdgeReplica::new(LOCAL).install_recovered(
            7,
            vec![ProjectionRecord::Invite(invite_record(2, 3, target, 2))]
        ),
        Err(ReplicaError::DanglingReference)
    );
    Ok(())
}
