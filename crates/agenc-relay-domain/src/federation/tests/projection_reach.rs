//! What the edges hear in rare cases: clients that leave together,
//! invitations of several people, another spelling of a nickname, and a mode
//! command that changes nothing.
#![forbid(unsafe_code)]

use super::*;
use crate::ModeChange;
use agenc_relay_types::FederationEventKind as K;

fn room() -> Result<ChannelNameValue, DomainError> {
    ChannelNameValue::parse("#room")
}

fn join(harness: &mut Harness, user: UserId) -> Result<MutationProjection, DomainError> {
    let name = room()?;
    let join = || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
    harness.run(user, join, &MutationContext::default())
}

fn channel_of(harness: &Harness) -> Result<ChannelInstanceId, DomainError> {
    harness
        .state
        .resolve_channel(&room()?)
        .ok_or(DomainError::NotFound)
}

fn invite(harness: &mut Harness, inviter: UserId, target: u8) -> Result<(), DomainError> {
    let name = room()?;
    let nickname = NicknameValue::parse(&format!("user{target}"))?;
    let build = || Ok(CanonicalCommand::invite(nickname.clone(), name.clone()));
    harness.run(inviter, build, &MutationContext::default())?;
    Ok(())
}

fn holds_invite(harness: &Harness, edge: ServerId, channel: ChannelInstanceId) -> bool {
    harness.index.edge(edge).is_some_and(|standing| {
        standing
            .keys()
            .any(|key| matches!(key, ProjectionKey::Invite(..)))
            && standing.holds_channel(channel)
    })
}

#[test]
fn mode_bits_omit_the_topic_bit_when_topics_are_unprotected() {
    let modes = crate::ChannelModes {
        invite_only: false,
        moderated: true,
        topic_protected: false,
        join_key: false,
    };
    assert_eq!(
        simple_mode_bits(modes, crate::Visibility::Listed),
        0b00_0110
    );
    assert_eq!(
        simple_mode_bits(modes, crate::Visibility::Unlisted),
        0b00_1110
    );
    assert_eq!(
        simple_mode_bits(modes, crate::Visibility::Secret),
        0b01_0110
    );
}

/// One event for each of them says from which channels it is gone, and why.
#[test]
fn clients_that_leave_together_have_their_own_last_words() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    let carol = harness.open(3, EDGE_B)?;
    let dave = harness.open(4, EDGE_A)?;
    for user in [alice, bob, carol, dave] {
        join(&mut harness, user)?;
    }
    let channel = channel_of(&harness)?;
    let plan = harness
        .state
        .plan_sessions_disconnected([bob, carol, dave])?;
    let last_words = [(bob, "gone fishing"), (dave, "Ping timeout")];
    let context = MutationContext {
        last_words: last_words
            .map(|(user, words)| (user, words.to_owned()))
            .into(),
        ..MutationContext::of_ends(SessionHideKind::ClientQuit)
    };
    let projection = harness.commit(plan, &context)?;
    for (edge, last) in [(EDGE_A, None), (EDGE_B, Some(K::ChannelHidden))] {
        let events = events_for(&projection, edge);
        let expected: Vec<K> = [K::SessionHidden; 3].into_iter().chain(last).collect();
        assert_eq!(kinds(&events), expected);
        let mut told = BTreeMap::new();
        for event in events {
            if let ProjectedEvent::SessionHidden {
                source,
                channels,
                kind,
                reason,
                ..
            } = event
            {
                assert_eq!(*kind, SessionHideKind::ClientQuit);
                let left = channels.iter().map(|(left, _)| *left);
                assert_eq!(left.collect::<Vec<_>>(), [channel]);
                told.insert(source.user_id, reason.as_str());
            }
        }
        let silent = [(carol, "")];
        assert_eq!(told, last_words.into_iter().chain(silent).collect());
    }
    assert_eq!(
        harness.state.session_user_ids().collect::<Vec<_>>(),
        [alice]
    );
    Ok(())
}

/// Two guests on different edges hold invites to the same channel; when one
/// leaves, only the edge that hosted it loses an invite copy.
#[test]
fn hiding_one_invited_guest_leaves_the_other_principals_invite_in_place() -> Result<(), DomainError>
{
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let _bob = harness.open(2, EDGE_A)?;
    let carol = harness.open(3, EDGE_B)?;
    join(&mut harness, alice)?;
    let channel = channel_of(&harness)?;
    invite(&mut harness, alice, 2)?;
    invite(&mut harness, alice, 3)?;
    assert!(holds_invite(&harness, EDGE_A, channel));
    assert!(holds_invite(&harness, EDGE_B, channel));
    let plan = harness.state.plan_session_disconnected(carol)?;
    let projection = harness.commit(plan, &MutationContext::default())?;
    assert_eq!(
        kinds(&events_for(&projection, EDGE_B)),
        vec![K::SessionHidden, K::InviteRemoved, K::ChannelHidden]
    );
    assert_eq!(
        kinds(&events_for(&projection, EDGE_A)),
        vec![K::ChannelPolicyChanged]
    );
    assert!(!holds_invite(&harness, EDGE_B, channel));
    assert!(holds_invite(&harness, EDGE_A, channel));
    Ok(())
}

/// The coordinator tells its own clients of somebody whom an edge serves.
#[test]
fn a_lost_session_is_told_to_everybody_it_shares_a_channel_with() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, LOCAL)?;
    let stranger = harness.open(3, LOCAL)?;
    join(&mut harness, alice)?;
    join(&mut harness, bob)?;
    let plan = harness.state.plan_session_disconnected(alice)?;
    let told: Vec<_> = plan.recipients().iter().collect();
    assert!(told.contains(&bob) && !told.contains(&stranger));
    Ok(())
}

#[test]
fn a_cleared_topic_reaches_the_edges_of_the_channel() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, LOCAL)?;
    let bob = harness.open(2, EDGE_A)?;
    join(&mut harness, alice)?;
    join(&mut harness, bob)?;
    for text in ["Tea", ""] {
        let clear = || {
            let text = TopicText::try_from_str(text, ControlPolicy::RejectAll)?;
            Ok(CanonicalCommand::topic_set(room()?, text))
        };
        let context = MutationContext::of_command(&harness.state, alice, &clear()?);
        let projection = harness.run(alice, clear, &context)?;
        assert_eq!(
            kinds(&events_for(&projection, EDGE_A)),
            vec![K::TopicChanged]
        );
    }
    Ok(())
}

/// The edges in the channel hear nothing. Only their rows of the channel are written again.
#[test]
fn a_mode_command_without_an_effective_change_projects_nothing() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    join(&mut harness, alice)?;
    join(&mut harness, bob)?;
    let name = room()?;
    let build = || CanonicalCommand::mode(name.clone(), vec![ModeChange::TopicProtected(true)]);
    let context = MutationContext {
        actor: Some(alice),
        ..MutationContext::default()
    };
    let projection = harness.run(alice, build, &context)?;
    assert_eq!(event_count(&projection), 0);
    for delta in &projection.edges {
        assert!(delta.removals.is_empty());
        let [ProjectionRecord::ChannelDetail(detail)] = delta.upserts.as_slice() else {
            return Err(DomainError::NotFound);
        };
        assert!(detail.name == name);
    }
    Ok(())
}

#[test]
fn another_spelling_of_a_nickname_reaches_the_edges() -> Result<(), DomainError> {
    let mut harness = Harness::new();
    let alice = harness.open(1, EDGE_A)?;
    let bob = harness.open(2, EDGE_B)?;
    join(&mut harness, alice)?;
    join(&mut harness, bob)?;
    let nick = || Ok(CanonicalCommand::nick(NicknameValue::parse("USER1")?));
    let projection = harness.run(alice, nick, &MutationContext::default())?;
    for edge in [EDGE_A, EDGE_B] {
        let events = events_for(&projection, edge);
        let [ProjectedEvent::NicknameChanged { old_nickname, view }] = events.as_slice() else {
            return Err(DomainError::InvariantViolation);
        };
        assert_eq!(old_nickname.presentation(), "user1");
        assert_eq!(view.source.nickname.presentation(), "USER1");
    }
    let home = harness.replicas.get(&EDGE_A);
    let copy = home.and_then(|replica| replica.session(alice));
    let copy = copy.ok_or(DomainError::NotFound)?;
    assert_eq!(copy.nickname.presentation(), "USER1");
    let session = harness.state.session(alice).ok_or(DomainError::NotFound)?;
    assert_eq!(copy.session_revision, session.revision());
    Ok(())
}
