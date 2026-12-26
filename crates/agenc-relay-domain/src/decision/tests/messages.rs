//! Messages to channels and people, and those that nobody gets.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn message_kick_history_and_join_policy_errors_are_closed() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let state = &mut fixture.state;
    let missing_name = ChannelNameValue::parse("#missing")?;
    let missing_message = MessageCommand::new(
        MessageKind::Privmsg,
        vec![MessageTarget::Channel(missing_name)],
        Some(MessageText::parse("x")?),
    )?;
    assert_eq!(
        rejected_message_error(
            state,
            &fixture.owner,
            CanonicalCommand::message(missing_message),
        )?,
        DomainError::SecretUnavailable
    );
    let outsider_message = MessageCommand::new(
        MessageKind::Privmsg,
        vec![MessageTarget::Channel(fixture.name.clone())],
        Some(MessageText::parse("x")?),
    )?;
    assert_eq!(
        rejected_message_error(
            state,
            &fixture.outsider,
            CanonicalCommand::message(outsider_message),
        )?,
        DomainError::Forbidden
    );

    let channel = state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.modes.moderated = true;
    let member_message = MessageCommand::new(
        MessageKind::Privmsg,
        vec![MessageTarget::Channel(fixture.name.clone())],
        Some(MessageText::parse("x")?),
    )?;
    assert_eq!(
        rejected_message_error(
            state,
            &fixture.member,
            CanonicalCommand::message(member_message),
        )?,
        DomainError::Forbidden
    );
    for (session, authorized) in [
        (&fixture.owner, Ok(())),
        (&fixture.outsider, Err(DomainError::Forbidden)),
        (&fixture.member, Err(DomainError::Forbidden)),
    ] {
        assert_eq!(
            state.require_channel_role(session, &fixture.name, Role::HalfOperator),
            authorized
        );
    }
    assert_eq!(
        state.authorize_history(&fixture.member, ChannelInstanceId::from_bytes(bytes(99))),
        Err(DomainError::SecretUnavailable)
    );
    assert_eq!(
        state.authorize_history(&fixture.outsider, fixture.channel_id),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        state.authorize_history(&fixture.member, fixture.channel_id),
        Err(DomainError::BadState)
    );

    state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .modes
        .join_key = true;
    let channel = state
        .channels
        .get(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    assert_eq!(
        state.check_join_existing(
            fixture.member.user_id,
            Principal::Account(fixture.member_account),
            channel,
            true,
            true,
            None,
        ),
        Err(DomainError::BadState)
    );
    assert_eq!(
        state.check_join_existing(
            fixture.outsider.user_id,
            Principal::Guest(fixture.outsider.user_id),
            channel,
            false,
            false,
            None,
        ),
        Err(DomainError::WrongKey)
    );
    let channel = state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.modes.join_key = false;
    channel.member_limit = Some(2);
    assert_eq!(
        state.check_join_existing(
            fixture.outsider.user_id,
            Principal::Guest(fixture.outsider.user_id),
            state
                .channels
                .get(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?,
            false,
            true,
            None,
        ),
        Err(DomainError::ChannelFull)
    );
    Ok(())
}

#[test]
fn message_planning_rejects_duplicate_external_ids_without_state_change() -> Result<(), DomainError>
{
    let fixture = fixture()?;
    let message = MessageCommand::new(
        MessageKind::Privmsg,
        vec![
            MessageTarget::User(fixture.member.nickname.clone()),
            MessageTarget::User(fixture.outsider.nickname.clone()),
        ],
        Some(MessageText::parse("duplicate ID")?),
    )?;
    let duplicate = MessageId::from_bytes(bytes(239));
    let before_revision = fixture.state.revision;
    let before_sessions = fixture.state.session_count();

    assert_eq!(
        fixture
            .state
            .plan_message(
                fixture.owner.user_id,
                message,
                ExternalInputs {
                    utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
                    message_ids: vec![duplicate, duplicate],
                    ..ExternalInputs::default()
                },
            )
            .err(),
        Some(DomainError::ExternalInputMismatch)
    );
    assert_eq!(fixture.state.revision, before_revision);
    assert_eq!(fixture.state.session_count(), before_sessions);
    fixture.state.validate()
}
