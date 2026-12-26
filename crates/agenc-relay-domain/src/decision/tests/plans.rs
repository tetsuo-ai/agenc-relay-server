//! What a plan says about itself, and the last checks before there is one.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn public_plan_helpers_cover_closed_variants() -> Result<(), DomainError> {
    let guest = session(11, None)?;
    let sender_account_id = account_id(12);
    let sender = session(12, Some(sender_account_id))?;

    for (index, request) in [
        ExternalInputRequest::UtcNow {
            request_sequence: 1,
        },
        ExternalInputRequest::MonotonicNow {
            request_sequence: 2,
        },
        ExternalInputRequest::Entropy {
            request_sequence: 3,
            purpose: EntropyPurpose::Invite,
            bytes: 16,
        },
        ExternalInputRequest::ChannelKeyVerification {
            request_sequence: 4,
            target_index: 0,
        },
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            request.request_sequence(),
            u16::try_from(index + 1).map_err(|_| DomainError::Overflow)?
        );
    }

    let mut recipients = RecipientSet::new();
    recipients.insert(guest.user_id);
    recipients.insert(guest.user_id);
    assert_eq!(recipients.len(), 1);
    assert!(!recipients.is_empty());
    assert_eq!(recipients.iter().collect::<Vec<_>>(), vec![guest.user_id]);

    let channel_failure = TargetFailure::channel(
        0,
        ChannelNameValue::parse("#failed")?,
        DomainError::Forbidden,
    )?;
    assert_eq!(channel_failure.target_index(), 0);
    assert_eq!(channel_failure.error(), DomainError::Forbidden);
    assert!(channel_failure.target().channel().is_some());
    assert!(channel_failure.target().user().is_none());
    let user_target = MessageTarget::User(NicknameValue::parse("failed")?);
    let user_failure = TargetFailure::message(1, &user_target, DomainError::NotFound)?;
    assert!(user_failure.target().channel().is_none());
    assert!(user_failure.target().user().is_some());

    assert_eq!(
        require_account(&guest),
        Err(DomainError::RegistrationRequired)
    );
    assert_eq!(require_account(&sender), Ok(sender_account_id));
    assert!(is_expensive_query(DomainCommandKind::Whois));
    assert!(!is_expensive_query(DomainCommandKind::Privmsg));
    Ok(())
}

#[test]
fn remaining_plan_guards_cover_owner_continuity_part_scope_and_extra_entropy()
-> Result<(), DomainError> {
    let mut fixture = fixture()?;
    assert_eq!(
        fixture
            .state
            .validate_account_deletion_roles(fixture.owner_account),
        Ok(())
    );
    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.persistence = PersistencePolicy::Registered;
    channel
        .role_grants
        .insert(fixture.owner_account, Role::Owner);
    assert_eq!(
        fixture
            .state
            .validate_account_deletion_roles(fixture.owner_account),
        Err(DomainError::BadState)
    );
    fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .role_grants
        .insert(fixture.member_account, Role::Owner);
    assert_eq!(
        fixture
            .state
            .validate_account_deletion_roles(fixture.owner_account),
        Ok(())
    );

    assert_eq!(
        fixture
            .state
            .plan_nick(fixture.owner.user_id, fixture.member.nickname.clone(),)
            .err(),
        Some(DomainError::BadState)
    );
    let reserved = NicknameValue::parse("member-reserved")?;
    fixture.state.apply_account_change(
        fixture.member_account,
        AccountChange::NickReserve(reserved.clone()),
        Revision::new(1),
    );
    for stranger in [fixture.owner.user_id, fixture.outsider.user_id] {
        assert_eq!(
            fixture.state.plan_nick(stranger, reserved.clone()).err(),
            Some(DomainError::Forbidden)
        );
    }
    assert!(matches!(
        fixture.state.plan_nick(fixture.member.user_id, reserved)?,
        PlanDecision::Mutation(_)
    ));
    assert!(matches!(
        fixture.state.plan_nick(
            fixture.owner.user_id,
            NicknameValue::parse("available-nick")?,
        )?,
        PlanDecision::Mutation(_)
    ));

    assert_eq!(
        fixture
            .state
            .rejected_plan(DomainCommandKind::Part, Vec::new(), false)
            .err(),
        Some(DomainError::InvariantViolation)
    );

    let first_id = ChannelInstanceId::from_bytes(bytes(230));
    let second_id = ChannelInstanceId::from_bytes(bytes(231));
    for (channel_id, name) in [(first_id, "#first-part"), (second_id, "#second-part")] {
        let channel = crate::ChannelState::new_ephemeral(
            channel_id,
            ChannelNameValue::parse(name)?,
            fixture.outsider.principal(),
            Membership::new(fixture.outsider.user_id, None, Role::Owner),
            UtcSecond::from_unix_seconds(10),
            Revision::new(1),
        );
        fixture.state.apply_join_new(channel, Revision::new(1));
    }
    let part_plan = mutation_of(fixture.state.plan_part_all(fixture.outsider.user_id)?)?;
    for channel_id in [first_id, second_id] {
        assert!(
            part_plan
                .events()
                .contains(&DomainEvent::ChannelDestroyed(channel_id))
        );
    }

    let message = MessageCommand::new(
        MessageKind::Privmsg,
        vec![MessageTarget::User(fixture.member.nickname.clone())],
        Some(MessageText::parse("extra")?),
    )?;
    assert_eq!(
        fixture
            .state
            .plan_message(
                fixture.owner.user_id,
                message,
                ExternalInputs {
                    utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
                    message_ids: vec![
                        MessageId::from_bytes(bytes(232)),
                        MessageId::from_bytes(bytes(233)),
                    ],
                    ..ExternalInputs::default()
                },
            )
            .err(),
        Some(DomainError::ExternalInputMismatch)
    );
    Ok(())
}

#[test]
fn channel_policy_matrix_covers_success_and_limits() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let state = &mut fixture.state;

    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::Register(ChannelInstanceId::from_bytes(bytes(199))),
        ),
        Err(DomainError::SecretUnavailable)
    );
    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::Register(fixture.channel_id),
        ),
        Ok(())
    );
    state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .creator = Principal::Guest(fixture.owner.user_id);
    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::Register(fixture.channel_id),
        ),
        Err(DomainError::BadState)
    );
    let channel = state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.creator = Principal::Account(fixture.owner_account);
    channel.persistence = PersistencePolicy::Registered;
    channel
        .role_grants
        .insert(fixture.owner_account, Role::Owner);
    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::Unregister(fixture.channel_id),
        ),
        Ok(())
    );
    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::History(fixture.channel_id, HistoryPolicy::OneHour),
        ),
        Ok(())
    );
    state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .visibility = Visibility::Unlisted;
    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::History(fixture.channel_id, HistoryPolicy::OneHour),
        ),
        Err(DomainError::BadState)
    );
    let channel = state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.visibility = Visibility::Listed;
    channel.persistence = PersistencePolicy::Ephemeral;
    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::History(fixture.channel_id, HistoryPolicy::Off),
        ),
        Ok(())
    );
    Ok(())
}
