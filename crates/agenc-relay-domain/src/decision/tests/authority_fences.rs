#![forbid(unsafe_code)]

//! Authorization decisions that refuse a caller, one per fence.
//!
//! Each case drives a real planning boundary — `authorize`, `plan_session_opened`
//! or the authorize/plan/apply mode path — so a refusal is observed as the
//! caller sees it and the refused state is re-read afterwards.

use agenc_relay_types::ServerId;

use super::*;
use crate::DirectMessagePolicy;

/// Plans one message through the real authorize/plan boundary and reports the
/// first target failure, or `None` when the target was accepted.
///
/// The planner asks for the time and one message identifier before it looks at
/// the target, so a refusal costs the same inputs as an accepted message.
fn message_outcome(
    state: &DomainState,
    sender: &SessionState,
    command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
) -> Result<Option<DomainError>, DomainError> {
    let plan = |inputs: Option<ExternalInputs>| -> Result<PlanDecision, DomainError> {
        let authorized = state
            .authorize(envelope(sender, state.revision, command()?))
            .map_err(|failure| failure.error())?;
        state.plan_authorized(authorized, inputs)
    };
    assert_eq!(external_of(plan(None)?)?.len(), 2);
    match plan(Some(message_inputs(1)))? {
        PlanDecision::Mutation(_) => Ok(None),
        decision => rejected_of(decision)?
            .failures()
            .first()
            .map(TargetFailure::error)
            .map(Some)
            .ok_or(DomainError::InvariantViolation),
    }
}

/// The federation-peer fence refuses execution for a session whose home peer is
/// suspended, refuses that session as a new direct-message target for anyone
/// else, changes no state while it refuses, and lifts completely on resume.
#[test]
fn a_suspended_home_peer_refuses_execution_and_direct_targeting() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let remote_home = ServerId::from_bytes(bytes(200));
    let mut seed = session_seed(40, None, 0)?;
    seed.home_server_id = remote_home;
    let remote = SessionState::from_seed(seed);
    let remote_user = remote.user_id;
    let remote_nickname = remote.nickname.clone();
    let state = &mut fixture.state;
    state.apply_session(remote, Revision::new(1)?);
    let local_home = ServerId::from_bytes(bytes(240));
    let direct = |nickname: &NicknameValue| -> Result<CanonicalCommand, DomainError> {
        Ok(CanonicalCommand::message(MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::User(nickname.clone())],
            Some(MessageText::parse("x")?),
        )?))
    };

    // The target is reachable before its home peer is suspended.
    assert_eq!(
        message_outcome(state, &fixture.owner, &|| direct(&remote_nickname),)?,
        None
    );

    let before = state.revision;
    state.suspend_federation_peer(remote_home);
    // The suspended session is refused as a direct-message target, and the
    // refusal is the same "no such nickname" answer an absent target receives.
    assert_eq!(
        message_outcome(state, &fixture.owner, &|| direct(&remote_nickname),)?,
        Some(DomainError::NotFound)
    );
    // Refusing changed nothing: the revision, the session and its nickname
    // index all stand, so the fence never deletes the grace-visible session.
    assert_eq!(state.revision, before);
    assert!(state.session(remote_user).is_some());
    assert!(!state.session_authority_available(remote_user));
    assert!(state.session_authority_available(fixture.owner.user_id));

    // Suspending the local home refuses the owner's own execution instead.
    state.suspend_federation_peer(local_home);
    assert_eq!(
        state
            .authorize(envelope(
                &fixture.owner,
                state.revision,
                direct(&remote_nickname)?
            ),)
            .err()
            .map(|failure| failure.error()),
        Some(DomainError::ServerBusy)
    );
    assert!(!state.session_authority_available(fixture.owner.user_id));
    assert_eq!(state.revision, before);

    // Resuming both peers restores execution and direct targeting exactly.
    state.resume_federation_peer(local_home);
    state.resume_federation_peer(remote_home);
    assert!(state.session_authority_available(fixture.owner.user_id));
    assert!(state.session_authority_available(remote_user));
    assert_eq!(
        message_outcome(state, &fixture.owner, &|| direct(&remote_nickname),)?,
        None
    );
    Ok(())
}

/// A session seed whose public cloak already belongs to a live session is
/// refused even though its session ID, user ID and nickname are all fresh.
#[test]
fn a_repeated_public_cloak_refuses_a_fresh_session_seed() -> Result<(), DomainError> {
    let fixture = fixture()?;
    let state = &fixture.state;
    let mut seed = session_seed(41, None, 0)?;
    // Every other index key is fresh; only the cloak repeats.
    assert!(state.session(seed.user_id).is_none());
    seed.public_cloak = fixture.owner.public_cloak;
    assert_eq!(
        state.plan_session_opened(seed).err(),
        Some(DomainError::BadState)
    );
    // The same seed with its own cloak is admitted, so the refusal above
    // rests on the cloak alone.
    let mut fresh = session_seed(41, None, 0)?;
    fresh.public_cloak = crate::model::test_public_cloak(41)?;
    state.plan_session_opened(fresh)?;
    Ok(())
}

/// A `Deny` direct-message policy refuses every other account, including one
/// that the recipient's contact set would admit under the `Contacts` policy.
#[test]
fn a_deny_direct_message_policy_refuses_a_contact_of_the_recipient() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let owner_account = fixture.owner_account;
    let member_nickname = fixture.member.nickname.clone();
    let state = &mut fixture.state;
    let target = state
        .accounts
        .get_mut(&fixture.member_account)
        .ok_or(DomainError::NotFound)?;
    target.direct_messages = DirectMessagePolicy::Contacts;
    target.contacts.insert(owner_account);
    let command = || -> Result<CanonicalCommand, DomainError> {
        Ok(CanonicalCommand::message(MessageCommand::new(
            MessageKind::Privmsg,
            vec![MessageTarget::User(member_nickname.clone())],
            Some(MessageText::parse("x")?),
        )?))
    };
    // A recorded contact passes under `Contacts`.
    assert_eq!(message_outcome(state, &fixture.owner, &command)?, None);

    let before = state.revision;
    state
        .accounts
        .get_mut(&fixture.member_account)
        .ok_or(DomainError::NotFound)?
        .direct_messages = DirectMessagePolicy::Deny;
    // `Deny` outranks the contact set: the same sender is now forbidden.
    assert_eq!(
        message_outcome(state, &fixture.owner, &command)?,
        Some(DomainError::Forbidden)
    );
    assert_eq!(state.revision, before);
    assert!(
        state
            .accounts
            .get(&fixture.member_account)
            .is_some_and(|account| account.contacts.contains(&owner_account))
    );
    Ok(())
}
