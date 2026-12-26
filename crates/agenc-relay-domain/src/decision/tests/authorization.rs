//! Who may do what, and what is said to those who may not.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn admission_and_authorization_reject_each_fence_and_role_failure() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let state = &mut fixture.state;
    let stale = CommandEnvelope::new(
        fixture.owner.session_id,
        fixture.owner.user_id,
        Revision::new(0),
        CanonicalCommand::list(Vec::new())?,
    );
    assert_eq!(
        state.authorize(stale).err().map(|failure| failure.error()),
        Some(DomainError::StaleRevision)
    );
    let unknown = session(9, None)?;
    assert_eq!(
        state
            .authorize(envelope(
                &unknown,
                state.revision,
                CanonicalCommand::list(Vec::new())?,
            ),)
            .err()
            .map(|failure| failure.error()),
        Some(DomainError::NotFound)
    );
    let wrong_session = CommandEnvelope::new(
        SessionId::from_bytes(bytes(99)),
        fixture.owner.user_id,
        state.revision,
        CanonicalCommand::list(Vec::new())?,
    );
    assert_eq!(
        state
            .authorize(wrong_session)
            .err()
            .map(|failure| failure.error()),
        Some(DomainError::StaleGeneration)
    );
    let missing = ChannelNameValue::parse("#missing")?;
    for command in [
        CanonicalCommand::mode(missing.clone(), vec![ModeChange::Moderated(true)])?,
        CanonicalCommand::topic_set(
            missing.clone(),
            TopicText::try_from_str("topic", ControlPolicy::RejectAll)?,
        ),
        CanonicalCommand::invite(fixture.member.nickname.clone(), missing.clone()),
        CanonicalCommand::kick(missing, vec![fixture.member.nickname.clone()], None)?,
    ] {
        assert_eq!(
            state
                .authorize(envelope(&fixture.owner, state.revision, command),)
                .err()
                .map(|failure| failure.error()),
            Some(DomainError::SecretUnavailable)
        );
    }
    assert_eq!(
        state
            .authorize(envelope(
                &fixture.member,
                state.revision,
                CanonicalCommand::mode(fixture.name.clone(), vec![ModeChange::Moderated(true)],)?,
            ),)
            .err()
            .map(|failure| failure.error()),
        Some(DomainError::Forbidden)
    );
    assert_eq!(
        state
            .authorize(envelope(
                &fixture.outsider,
                state.revision,
                CanonicalCommand::topic_set(
                    fixture.name.clone(),
                    TopicText::try_from_str("topic", ControlPolicy::RejectAll)?,
                ),
            ),)
            .err()
            .map(|failure| failure.error()),
        Some(DomainError::Forbidden)
    );
    Ok(())
}

#[test]
fn authorization_helpers_cover_invariant_quiet_and_success_paths() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let missing_channel_id = ChannelInstanceId::from_bytes(bytes(200));
    let broken_name = ChannelNameValue::parse("#broken")?;
    fixture
        .state
        .channel_names
        .insert(broken_name.clone(), missing_channel_id);
    assert_eq!(
        fixture
            .state
            .authorize_topic_change(&fixture.owner, &broken_name),
        Err(DomainError::InvariantViolation)
    );
    assert_eq!(
        fixture
            .state
            .require_channel_role(&fixture.owner, &broken_name, Role::HalfOperator),
        Err(DomainError::InvariantViolation)
    );
    assert_eq!(
        fixture
            .state
            .authorize_channel_message(&fixture.owner, &broken_name, MessageKind::Privmsg,),
        Err(DomainError::InvariantViolation)
    );

    assert_eq!(
        fixture
            .state
            .require_channel_role(&fixture.owner, &fixture.name, Role::Owner),
        Ok(())
    );
    assert_eq!(
        fixture
            .state
            .authorize_topic_change(&fixture.owner, &fixture.name),
        Ok(())
    );
    assert_eq!(
        fixture.state.authorize_channel_message(
            &fixture.owner,
            &fixture.name,
            MessageKind::Privmsg,
        ),
        Ok(())
    );

    fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .bans
        .push(crate::ListEntry::new(
            EntryId::from_bytes(bytes(201)),
            TypedMask::parse("$q:$n:test2")?,
            Principal::Account(fixture.owner_account),
            UtcSecond::from_unix_seconds(10),
        ));
    assert_eq!(
        fixture
            .state
            .authorize_topic_change(&fixture.member, &fixture.name),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        fixture.state.authorize_channel_message(
            &fixture.member,
            &fixture.name,
            MessageKind::Privmsg,
        ),
        Err(DomainError::Forbidden)
    );
    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.bans.clear();
    channel.modes.topic_protected = true;
    assert_eq!(
        fixture
            .state
            .authorize_topic_change(&fixture.member, &fixture.name),
        Err(DomainError::Forbidden)
    );

    let missing_target = NicknameValue::parse("missing-direct")?;
    let now = UtcSecond::from_unix_seconds(20);
    assert_eq!(
        fixture
            .state
            .authorize_direct_message(&fixture.owner, &missing_target, now),
        Err(DomainError::NotFound)
    );
    fixture
        .state
        .nicknames
        .insert(missing_target.clone(), UserId::from_bytes(bytes(202)));
    assert_eq!(
        fixture
            .state
            .authorize_direct_message(&fixture.owner, &missing_target, now),
        Err(DomainError::InvariantViolation)
    );
    assert_eq!(
        fixture
            .state
            .authorize_direct_message(&fixture.owner, &fixture.outsider.nickname, now),
        Ok(())
    );
    fixture.state.accounts.remove(&fixture.member_account);
    assert_eq!(
        fixture
            .state
            .authorize_direct_message(&fixture.owner, &fixture.member.nickname, now),
        Err(DomainError::InvariantViolation)
    );

    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.history = HistoryPolicy::OneHour;
    channel.persistence = PersistencePolicy::Registered;
    assert_eq!(
        fixture
            .state
            .authorize_history(&fixture.member, fixture.channel_id),
        Ok(())
    );
    Ok(())
}

#[test]
fn committed_admin_policy_suspends_accounts_and_quarantines_delivery() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let initial_state_revision = fixture.state.revision();
    let expires_at = UtcSecond::from_unix_seconds(100);
    fixture
        .state
        .admin_suspend_account(fixture.owner_account, expires_at)?;
    assert_eq!(
        fixture.state.revision(),
        next_revision(initial_state_revision)?
    );
    assert_eq!(
        fixture
            .state
            .account(fixture.owner_account)
            .ok_or(DomainError::NotFound)?
            .revision(),
        next_revision(initial_state_revision)?
    );
    assert!(
        fixture
            .state
            .account_is_suspended(fixture.owner_account, UtcSecond::from_unix_seconds(99))
    );
    assert!(
        !fixture
            .state
            .account_is_suspended(fixture.owner_account, expires_at)
    );
    assert_eq!(
        fixture.state.users_for_account(fixture.owner_account),
        vec![fixture.owner.user_id]
    );
    fixture.state.admin_restore_account(fixture.owner_account)?;
    assert_eq!(
        fixture.state.revision(),
        next_revision(next_revision(initial_state_revision)?)?
    );
    assert_eq!(
        fixture
            .state
            .account(fixture.owner_account)
            .ok_or(DomainError::NotFound)?
            .revision(),
        next_revision(next_revision(initial_state_revision)?)?
    );
    assert!(
        !fixture
            .state
            .account_has_admin_suspension(fixture.owner_account)
    );

    assert_eq!(
        fixture.state.admin_quarantine_channel(fixture.channel_id),
        Err(DomainError::NotFound)
    );
    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::NotFound)?;
    register_channel_roles(channel);
    fixture.state.admin_quarantine_channel(fixture.channel_id)?;
    let message = MessageCommand::new(
        MessageKind::Privmsg,
        vec![MessageTarget::Channel(fixture.name.clone())],
        Some(MessageText::parse("x")?),
    )?;
    assert_eq!(
        rejected_message_error(
            &fixture.state,
            &fixture.owner,
            CanonicalCommand::message(message),
        )?,
        DomainError::Forbidden
    );
    Ok(())
}

#[test]
fn history_authorization_rechecks_membership_and_every_channel_guard() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let id = fixture.channel_id;
    assert_eq!(
        fixture
            .state
            .authorize_history(&fixture.member, ChannelInstanceId::from_bytes([255; 16])),
        Err(DomainError::SecretUnavailable)
    );
    assert_eq!(
        fixture.state.authorize_history(&fixture.outsider, id),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        fixture.state.authorize_history(&fixture.member, id),
        Err(DomainError::BadState)
    );
    for variant in 0..4 {
        let channel = fixture
            .state
            .channels
            .get_mut(&id)
            .ok_or(DomainError::NotFound)?;
        channel.history = HistoryPolicy::OneHour;
        channel.admin_quarantined = variant == 2;
        channel.visibility = if variant == 0 {
            Visibility::Secret
        } else {
            Visibility::Listed
        };
        channel.persistence = if variant == 1 {
            PersistencePolicy::Ephemeral
        } else {
            PersistencePolicy::Registered
        };
        let expected = match variant {
            0..3 => Err(DomainError::BadState),
            _ => Ok(()),
        };
        assert_eq!(
            fixture.state.authorize_history(&fixture.member, id),
            expected
        );
    }
    Ok(())
}
