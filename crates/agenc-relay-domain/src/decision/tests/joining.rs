//! Coming into channels, leaving them, and the limits of both.
#![forbid(unsafe_code)]

use super::*;

/// A full hidden channel still hides its existence from a
/// guest and from an authenticated non-member at, below and above a
/// lowered operational member ceiling, while a listed channel keeps its
/// capacity outcome for the same requester.
#[test]
fn hidden_full_channel_still_hides_existence() -> Result<(), DomainError> {
    for visibility in [Visibility::Secret, Visibility::Unlisted] {
        for ceiling in [1_usize, 2, 3] {
            let mut f = fixture()?;
            let stranger_account = account_id(3);
            f.state.apply_account(
                AccountState::new(
                    stranger_account,
                    [1; 32],
                    agenc_relay_types::Generation::new(1),
                    Revision::new(1),
                ),
                Revision::new(1),
            );
            let stranger = session(4, Some(stranger_account))?;
            f.state
                .apply_session(session(4, Some(stranger_account))?, Revision::new(1));
            let mut limits = crate::OperationalLimits::HARD_MAX.values();
            limits.members_per_channel = ceiling;
            f.state
                .set_operational_limits(crate::OperationalLimits::new(limits)?);
            f.state
                .channels
                .get_mut(&f.channel_id)
                .ok_or(DomainError::InvariantViolation)?
                .visibility = visibility;
            for (user_id, principal) in [
                (f.outsider.user_id, f.outsider.principal()),
                (stranger.user_id, stranger.principal()),
            ] {
                let result = f.state.check_join_existing(
                    user_id,
                    principal,
                    f.state
                        .channel(f.channel_id)
                        .ok_or(DomainError::InvariantViolation)?,
                    false,
                    false,
                    None,
                );
                assert_eq!(
                    result,
                    Err(DomainError::SecretUnavailable),
                    "{visibility:?} at ceiling {ceiling}"
                );
            }
            // The same population on a listed channel reports capacity to
            // the authenticated non-member exactly when it is full.
            f.state
                .channels
                .get_mut(&f.channel_id)
                .ok_or(DomainError::InvariantViolation)?
                .visibility = Visibility::Listed;
            let listed = f.state.check_join_existing(
                stranger.user_id,
                stranger.principal(),
                f.state
                    .channel(f.channel_id)
                    .ok_or(DomainError::InvariantViolation)?,
                false,
                false,
                None,
            );
            if ceiling <= 2 {
                assert_eq!(listed, Err(DomainError::ChannelFull), "ceiling {ceiling}");
            } else {
                assert_eq!(listed, Ok(None), "ceiling {ceiling}");
            }
        }
    }
    Ok(())
}

#[test]
fn hidden_channel_join_admits_non_members_only_by_invite_exception_or_key()
-> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let visitor_account = account_id(4);
    fixture.state.apply_account(
        AccountState::new(
            visitor_account,
            [1; 32],
            agenc_relay_types::Generation::new(1),
            Revision::new(1),
        ),
        Revision::new(1),
    );
    fixture
        .state
        .apply_session(session(4, Some(visitor_account))?, Revision::new(1));
    let visitor = session(4, Some(visitor_account))?;
    let owner_principal = fixture.owner.principal();
    let mut channel = fixture
        .state
        .channels
        .remove(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    let visitor_entry = |seed: u8| -> Result<crate::ListEntry, DomainError> {
        Ok(crate::ListEntry::new(
            EntryId::from_bytes(bytes(seed)),
            TypedMask::parse("$n:test4")?,
            owner_principal,
            UtcSecond::from_unix_seconds(10),
        ))
    };
    let join = |state: &DomainState,
                target: &crate::ChannelState,
                key_supplied: bool,
                key_ok: bool,
                now: Option<MonotonicTick>| {
        state.check_join_existing(
            visitor.user_id,
            visitor.principal(),
            target,
            key_supplied,
            key_ok,
            now,
        )
    };

    assert_eq!(join(&fixture.state, &channel, false, true, None), Ok(None));
    for visibility in [Visibility::Unlisted, Visibility::Secret] {
        channel.visibility = visibility;
        assert_eq!(
            join(&fixture.state, &channel, false, true, None),
            Err(DomainError::SecretUnavailable)
        );
    }

    channel.bans.push(visitor_entry(230)?);
    assert_eq!(
        join(&fixture.state, &channel, false, true, None),
        Err(DomainError::SecretUnavailable)
    );
    channel.invite_exceptions.push(visitor_entry(231)?);
    assert_eq!(
        join(&fixture.state, &channel, false, true, None),
        Err(DomainError::Banned)
    );
    channel.bans.clear();
    assert_eq!(join(&fixture.state, &channel, false, true, None), Ok(None));
    channel.invite_exceptions.clear();

    let invite_id = InviteId::from_bytes(bytes(232));
    channel.invites.insert(
        invite_id,
        Invite {
            invite_id,
            target: visitor.principal(),
            inviter: fixture.owner.user_id,
            creation_revision: Revision::new(1),
            expires_at: MonotonicTick::from_ticks(100),
            expires_at_utc: UtcSecond::from_unix_seconds(610),
        },
    );
    assert_eq!(
        join(
            &fixture.state,
            &channel,
            false,
            true,
            Some(MonotonicTick::from_ticks(50)),
        ),
        Ok(Some(invite_id))
    );
    assert_eq!(
        join(
            &fixture.state,
            &channel,
            false,
            true,
            Some(MonotonicTick::from_ticks(100)),
        ),
        Err(DomainError::SecretUnavailable)
    );
    channel.invites.clear();

    assert_eq!(
        join(&fixture.state, &channel, true, true, None),
        Err(DomainError::SecretUnavailable)
    );
    channel.modes.join_key = true;
    assert_eq!(
        join(&fixture.state, &channel, false, true, None),
        Err(DomainError::SecretUnavailable)
    );
    assert_eq!(
        join(&fixture.state, &channel, true, false, None),
        Err(DomainError::SecretUnavailable)
    );
    assert_eq!(join(&fixture.state, &channel, true, true, None), Ok(None));
    channel.modes.join_key = false;
    channel.visibility = Visibility::Listed;
    fixture.state.channels.insert(fixture.channel_id, channel);
    Ok(())
}

#[test]
fn join_and_part_planners_cover_masks_invites_keys_and_identity_collisions()
-> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let mut channel = fixture
        .state
        .channels
        .remove(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.member.user_id,
            fixture.member.principal(),
            &channel,
            false,
            true,
            None,
        ),
        Err(DomainError::BadState)
    );

    channel.visibility = Visibility::Unlisted;
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            None,
        ),
        Err(DomainError::SecretUnavailable)
    );
    channel.visibility = Visibility::Listed;
    channel.bans.push(crate::ListEntry::new(
        EntryId::from_bytes(bytes(220)),
        TypedMask::parse("$n:test3")?,
        fixture.owner.principal(),
        UtcSecond::from_unix_seconds(10),
    ));
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            None,
        ),
        Err(DomainError::Banned)
    );
    channel.exceptions.push(crate::ListEntry::new(
        EntryId::from_bytes(bytes(221)),
        TypedMask::parse("$n:test3")?,
        fixture.owner.principal(),
        UtcSecond::from_unix_seconds(10),
    ));
    assert!(!effective_mask(&channel, &fixture.outsider, false));
    channel.bans.clear();
    channel.exceptions.clear();

    channel.modes.invite_only = true;
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            Some(MonotonicTick::from_ticks(10)),
        ),
        Err(DomainError::InviteOnly)
    );
    channel.invite_exceptions.push(crate::ListEntry::new(
        EntryId::from_bytes(bytes(222)),
        TypedMask::parse("$n:test3")?,
        fixture.owner.principal(),
        UtcSecond::from_unix_seconds(10),
    ));
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            Some(MonotonicTick::from_ticks(10)),
        ),
        Ok(None)
    );
    channel.invite_exceptions.clear();
    let invite_id = InviteId::from_bytes(bytes(223));
    channel.invites.insert(
        invite_id,
        Invite {
            invite_id,
            target: fixture.outsider.principal(),
            inviter: fixture.owner.user_id,
            creation_revision: Revision::new(1),
            expires_at: MonotonicTick::from_ticks(100),
            expires_at_utc: UtcSecond::from_unix_seconds(610),
        },
    );
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            Some(MonotonicTick::from_ticks(50)),
        ),
        Ok(Some(invite_id))
    );
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            Some(MonotonicTick::from_ticks(100)),
        ),
        Err(DomainError::InviteOnly)
    );
    channel.modes.invite_only = false;
    channel.invites.clear();

    channel.modes.join_key = true;
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            None,
        ),
        Err(DomainError::WrongKey)
    );
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            true,
            false,
            None,
        ),
        Err(DomainError::WrongKey)
    );
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            true,
            true,
            None,
        ),
        Ok(None)
    );
    channel.modes.join_key = false;
    channel.member_limit = Some(2);
    assert_eq!(
        fixture.state.check_join_existing(
            fixture.outsider.user_id,
            fixture.outsider.principal(),
            &channel,
            false,
            true,
            None,
        ),
        Err(DomainError::ChannelFull)
    );
    channel.member_limit = None;
    fixture.state.channels.insert(fixture.channel_id, channel);

    let mut requests = Vec::new();
    fixture.state.join_requests(
        &[
            crate::ChannelTarget::new(ChannelNameValue::parse("#new-request")?, true),
            crate::ChannelTarget::new(fixture.name.clone(), false),
        ],
        &mut requests,
    )?;
    assert!(requests.iter().any(|request| matches!(
        request,
        ExternalInputRequest::Entropy {
            purpose: EntropyPurpose::ChannelInstance(0),
            ..
        }
    )));
    assert!(requests.iter().any(|request| matches!(
        request,
        ExternalInputRequest::ChannelKeyVerification {
            target_index: 0,
            ..
        }
    )));

    let colliding = fixture.state.plan_join(
        fixture.outsider.user_id,
        fixture.outsider.principal(),
        vec![crate::ChannelTarget::new(
            ChannelNameValue::parse("#collision")?,
            false,
        )],
        ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
            channel_ids: vec![fixture.channel_id],
            ..ExternalInputs::default()
        },
    );
    assert_eq!(colliding.err(), Some(DomainError::ExternalInputMismatch));

    let repeated_id = ChannelInstanceId::from_bytes(bytes(224));
    let repeated = fixture.state.plan_join(
        fixture.outsider.user_id,
        fixture.outsider.principal(),
        vec![
            crate::ChannelTarget::new(ChannelNameValue::parse("#new-one")?, false),
            crate::ChannelTarget::new(ChannelNameValue::parse("#new-two")?, false),
        ],
        ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
            channel_ids: vec![repeated_id, repeated_id],
            ..ExternalInputs::default()
        },
    );
    assert_eq!(repeated.err(), Some(DomainError::ExternalInputMismatch));

    let missing_part = fixture.state.plan_part(
        fixture.outsider.user_id,
        vec![ChannelNameValue::parse("#missing-part")?],
    )?;
    assert!(matches!(missing_part, PlanDecision::Rejected(_)));
    let forbidden_part = fixture
        .state
        .plan_part(fixture.outsider.user_id, vec![fixture.name.clone()])?;
    assert!(matches!(forbidden_part, PlanDecision::Rejected(_)));
    Ok(())
}

#[test]
fn network_membership_and_role_caps_reject_the_next_entry() -> Result<(), DomainError> {
    {
        let mut fixture = fixture()?;
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.memberships.clear();
        for index in 0..crate::model::MAX_MEMBERS_PER_CHANNEL {
            let mut raw = [0_u8; 16];
            raw[..8].copy_from_slice(
                &u64::try_from(index)
                    .map_err(|_| DomainError::Overflow)?
                    .to_be_bytes(),
            );
            raw[15] = 77;
            let user_id = UserId::from_bytes(raw);
            channel
                .memberships
                .insert(user_id, Membership::new(user_id, None, Role::Member));
        }
        assert_eq!(
            fixture.state.check_join_existing(
                fixture.outsider.user_id,
                fixture.outsider.principal(),
                fixture
                    .state
                    .channels
                    .get(&fixture.channel_id)
                    .ok_or(DomainError::InvariantViolation)?,
                false,
                true,
                None,
            ),
            Err(DomainError::ChannelFull)
        );
    }

    {
        let mut fixture = fixture()?;
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        channel.persistence = PersistencePolicy::Registered;
        channel.role_grants.clear();
        for index in 0..crate::model::MAX_ROLE_GRANTS_PER_CHANNEL {
            let mut raw = [0_u8; 16];
            raw[..8].copy_from_slice(
                &u64::try_from(index)
                    .map_err(|_| DomainError::Overflow)?
                    .to_be_bytes(),
            );
            raw[15] = 88;
            channel.role_grants.insert(
                AccountId::from_random(AccountRandomId::from_bytes(raw)),
                Role::Voice,
            );
        }
        let channel = fixture
            .state
            .channels
            .get(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        assert_eq!(
            validate_role_vector_final(
                &fixture.state,
                channel,
                &[ModeChange::Role {
                    operation: ModeOperation::Add,
                    target: fixture.member.nickname.clone(),
                    role: Role::Voice,
                }],
            ),
            Err(DomainError::LimitExceeded)
        );
    }
    Ok(())
}

#[test]
fn an_invitation_needs_an_identifier_of_its_own() -> Result<(), DomainError> {
    let make_inputs = |invite_id, now| ExternalInputs {
        monotonic_now: Some(MonotonicTick::from_ticks(now)),
        utc_now: Some(UtcMillisecond::from_unix_milliseconds(10_000)),
        invite_ids: vec![invite_id],
        ..ExternalInputs::default()
    };

    let mut collision = fixture()?;
    let collision_id = InviteId::from_bytes(bytes(240));
    collision
        .state
        .channels
        .get_mut(&collision.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .invites
        .insert(
            collision_id,
            Invite {
                invite_id: collision_id,
                target: collision.outsider.principal(),
                inviter: collision.owner.user_id,
                creation_revision: Revision::new(1),
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(610),
            },
        );
    assert_eq!(
        collision
            .state
            .plan_invite(
                collision.owner.user_id,
                collision.outsider.nickname.clone(),
                collision.name.clone(),
                make_inputs(collision_id, 10),
            )
            .err(),
        Some(DomainError::ExternalInputMismatch)
    );
    Ok(())
}
