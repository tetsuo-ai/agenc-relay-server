//! The modes of channels: who may change them, and what a line of changes leaves.
#![forbid(unsafe_code)]

use super::*;

fn role_change_parts(
    change: ModeChange,
) -> Result<(ModeOperation, NicknameValue, Role), DomainError> {
    match change {
        ModeChange::Role {
            operation,
            target,
            role,
        } => Ok((operation, target, role)),
        _ => Err(DomainError::InvariantViolation),
    }
}

fn validate_mode_change(
    state: &DomainState,
    channel: &crate::ChannelState,
    actor_role: Role,
    actor_account: Option<AccountId>,
    change: &ModeChange,
) -> Result<(), DomainError> {
    let mut validation = ModeValidationState::new(channel, 1)?;
    validation.validate_and_apply(state, channel, actor_role, actor_account, change)?;
    validation.validate_final(channel)
}

fn validate_role_change(
    state: &DomainState,
    channel: &crate::ChannelState,
    actor_role: Role,
    operation: ModeOperation,
    target: &NicknameValue,
    role: Role,
) -> Result<(), DomainError> {
    validate_mode_authority(
        actor_role,
        None,
        &ModeChange::Role {
            operation,
            target: target.clone(),
            role,
        },
    )?;
    let (_, current, _) = resolve_mode_role_subject(state, channel, target)?;
    resulting_role(current, operation, role).map(|_| ())
}

#[test]
fn mode_and_channel_validators_cover_rejections() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let state = &mut fixture.state;
    let channel = state
        .channels
        .get(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    assert_eq!(
        validate_mode_change(
            state,
            channel,
            Role::HalfOperator,
            Some(fixture.owner_account),
            &ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            },
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_mode_change(
            state,
            channel,
            Role::Member,
            Some(fixture.owner_account),
            &ModeChange::TopicProtected(false),
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_mode_change(
            state,
            channel,
            Role::Owner,
            Some(fixture.owner_account),
            &ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$q:$n:test")?,
            },
        ),
        Err(DomainError::InvalidMask)
    );
    assert_eq!(
        validate_mode_change(
            state,
            channel,
            Role::HalfOperator,
            Some(fixture.owner_account),
            &ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$q:$n:test")?,
            },
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_role_change(
            state,
            channel,
            Role::Member,
            ModeOperation::Add,
            &fixture.member.nickname,
            Role::Voice,
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_role_change(
            state,
            channel,
            Role::Owner,
            ModeOperation::Add,
            &NicknameValue::parse("missing")?,
            Role::Voice,
        ),
        Err(DomainError::NotFound)
    );
    assert_eq!(
        validate_role_change(
            state,
            channel,
            Role::Owner,
            ModeOperation::Add,
            &fixture.outsider.nickname,
            Role::Voice,
        ),
        Err(DomainError::NotFound)
    );
    assert_eq!(
        validate_role_change(
            state,
            channel,
            Role::Owner,
            ModeOperation::Add,
            &fixture.owner.nickname,
            Role::Owner,
        ),
        Ok(())
    );
    assert_eq!(
        validate_role_change(
            state,
            channel,
            Role::Owner,
            ModeOperation::Remove,
            &fixture.member.nickname,
            Role::Member,
        ),
        Err(DomainError::InvalidArgument)
    );

    assert_eq!(
        validate_channel_setting(
            state,
            fixture.outsider.user_id,
            fixture.owner_account,
            ChannelCommand::Register(fixture.channel_id),
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_channel_setting(
            state,
            fixture.owner.user_id,
            fixture.owner_account,
            ChannelCommand::Unregister(fixture.channel_id),
        ),
        Err(DomainError::BadState)
    );
    Ok(())
}

#[test]
fn mode_validation_and_role_application_cover_every_authority_class() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let mut channel = fixture
        .state
        .channels
        .remove(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    let state = &fixture.state;

    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Owner,
            None,
            &ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            },
        ),
        Err(DomainError::RegistrationRequired)
    );
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Member,
            Some(fixture.owner_account),
            &ModeChange::Visibility {
                operation: ModeOperation::Remove,
                mode: VisibilityMode::Secret,
            },
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::HalfOperator,
            Some(fixture.owner_account),
            &ModeChange::MemberLimit(Some(0)),
        ),
        Err(DomainError::InvalidArgument)
    );
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Member,
            Some(fixture.owner_account),
            &ModeChange::MemberLimit(Some(10)),
        ),
        Err(DomainError::Forbidden)
    );

    let plain_mask = TypedMask::parse("$n:blocked*")?;
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::HalfOperator,
            Some(fixture.owner_account),
            &ModeChange::AddMask {
                list: MaskList::Ban,
                mask: plain_mask,
            },
        ),
        Ok(())
    );
    let quiet_mask = || TypedMask::parse("$q:$n:quiet*");
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Operator,
            Some(fixture.owner_account),
            &ModeChange::AddMask {
                list: MaskList::Exception,
                mask: quiet_mask()?,
            },
        ),
        Err(DomainError::InvalidMask)
    );
    let quiet_id = EntryId::from_bytes(bytes(80));
    channel.bans.push(crate::ListEntry::new(
        quiet_id,
        quiet_mask()?,
        Principal::Account(fixture.owner_account),
        UtcSecond::from_unix_seconds(10),
    ));
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::HalfOperator,
            Some(fixture.owner_account),
            &ModeChange::RemoveMask {
                list: MaskList::Ban,
                mask: quiet_mask()?,
            },
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Operator,
            Some(fixture.owner_account),
            &ModeChange::RemoveMask {
                list: MaskList::Ban,
                mask: quiet_mask()?,
            },
        ),
        Ok(())
    );
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Member,
            Some(fixture.owner_account),
            &ModeChange::RemoveMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:missing")?,
            },
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Owner,
            Some(fixture.owner_account),
            &ModeChange::RemoveMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:missing")?,
            },
        ),
        Ok(())
    );

    assert_eq!(
        validate_mode_vector(
            state,
            &channel,
            fixture.owner.user_id,
            &[ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:one")?,
            }],
            &[],
        ),
        Err(DomainError::ExternalInputMismatch)
    );
    let repeated_id = EntryId::from_bytes(bytes(82));
    assert_eq!(
        validate_mode_vector(
            state,
            &channel,
            fixture.owner.user_id,
            &[
                ModeChange::AddMask {
                    list: MaskList::Exception,
                    mask: TypedMask::parse("$n:one")?,
                },
                ModeChange::AddMask {
                    list: MaskList::InviteException,
                    mask: TypedMask::parse("$n:two")?,
                },
            ],
            &[repeated_id, repeated_id],
        ),
        Err(DomainError::ExternalInputMismatch)
    );
    assert_eq!(
        validate_mode_vector(
            state,
            &channel,
            fixture.owner.user_id,
            &[ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:three")?,
            }],
            &[quiet_id],
        ),
        Err(DomainError::ExternalInputMismatch)
    );

    channel.persistence = PersistencePolicy::Registered;
    channel
        .role_grants
        .insert(fixture.owner_account, Role::Owner);
    for membership in channel.memberships.values_mut() {
        let Some(account_id) = membership.account_id else {
            continue;
        };
        membership.session_role = Role::Member;
        membership.effective_role = channel
            .role_grants
            .get(&account_id)
            .copied()
            .unwrap_or(Role::Member);
    }
    let remove_owner = ModeChange::Role {
        operation: ModeOperation::Remove,
        target: fixture.owner.nickname.clone(),
        role: Role::Owner,
    };
    assert_eq!(
        validate_role_vector_final(state, &channel, &[remove_owner]),
        Err(DomainError::BadState)
    );
    let add_owner = ModeChange::Role {
        operation: ModeOperation::Add,
        target: fixture.member.nickname.clone(),
        role: Role::Owner,
    };
    assert_eq!(
        validate_role_vector_final(state, &channel, &[add_owner]),
        Ok(())
    );

    apply_role_change(
        &state.nicknames,
        &mut channel,
        ModeOperation::Add,
        &NicknameValue::parse("missing")?,
        Role::Voice,
    );
    channel.memberships.insert(
        fixture.outsider.user_id,
        Membership::new(fixture.outsider.user_id, None, Role::Member),
    );
    apply_role_change(
        &state.nicknames,
        &mut channel,
        ModeOperation::Add,
        &fixture.outsider.nickname,
        Role::Voice,
    );
    assert_eq!(channel.role_of(fixture.outsider.user_id), Some(Role::Voice));
    apply_role_change(
        &state.nicknames,
        &mut channel,
        ModeOperation::Add,
        &fixture.member.nickname,
        Role::Operator,
    );
    assert_eq!(
        channel.role_of(fixture.member.user_id),
        Some(Role::Operator)
    );

    channel.bans.clear();
    for index in 0..crate::model::MAX_MASK_ENTRIES_PER_LIST {
        let mut raw = [0_u8; 16];
        raw[..8].copy_from_slice(
            &u64::try_from(index)
                .map_err(|_| DomainError::Overflow)?
                .to_be_bytes(),
        );
        channel.bans.push(crate::ListEntry::new(
            EntryId::from_bytes(raw),
            TypedMask::parse("$n:full")?,
            Principal::Account(fixture.owner_account),
            UtcSecond::from_unix_seconds(10),
        ));
    }
    assert_eq!(
        validate_mode_change(
            state,
            &channel,
            Role::Owner,
            Some(fixture.owner_account),
            &ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:overflow")?,
            },
        ),
        Err(DomainError::LimitExceeded)
    );
    Ok(())
}

#[test]
fn mode_vectors_simulate_client_order_and_check_only_the_final_state() -> Result<(), DomainError> {
    {
        let fixture = fixture()?;
        let channel = fixture
            .state
            .channels
            .get(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        let private_then_secret = [
            ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Unlisted,
            },
            ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            },
        ];
        validate_mode_vector(
            &fixture.state,
            channel,
            fixture.owner.user_id,
            &private_then_secret,
            &[],
        )?;
        let final_visibility =
            private_then_secret
                .iter()
                .fold(channel.visibility, |current, change| match change {
                    ModeChange::Visibility { operation, mode } => {
                        resulting_visibility(current, *operation, *mode)
                    }
                    _ => current,
                });
        assert_eq!(final_visibility, Visibility::Secret);
    }

    {
        let mut fixture = fixture()?;
        let mut channel = fixture
            .state
            .channels
            .remove(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        let raise_without_demotion = [
            ModeChange::Role {
                operation: ModeOperation::Add,
                target: fixture.member.nickname.clone(),
                role: Role::Operator,
            },
            ModeChange::Role {
                operation: ModeOperation::Add,
                target: fixture.member.nickname.clone(),
                role: Role::Voice,
            },
        ];
        validate_mode_vector(
            &fixture.state,
            &channel,
            fixture.owner.user_id,
            &raise_without_demotion,
            &[],
        )?;
        for change in raise_without_demotion {
            let (operation, target, role) = role_change_parts(change)?;
            apply_role_change(
                &fixture.state.nicknames,
                &mut channel,
                operation,
                &target,
                role,
            );
        }
        assert_eq!(
            channel.role_of(fixture.member.user_id),
            Some(Role::Operator)
        );
    }

    {
        let mut fixture = fixture()?;
        let mut channel = fixture
            .state
            .channels
            .remove(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        register_channel_roles(&mut channel);
        let transfer = [
            ModeChange::Role {
                operation: ModeOperation::Remove,
                target: fixture.owner.nickname.clone(),
                role: Role::Owner,
            },
            ModeChange::Role {
                operation: ModeOperation::Add,
                target: fixture.member.nickname.clone(),
                role: Role::Owner,
            },
        ];
        validate_mode_vector(
            &fixture.state,
            &channel,
            fixture.owner.user_id,
            &transfer,
            &[],
        )?;
        for change in transfer {
            let (operation, target, role) = role_change_parts(change)?;
            apply_role_change(
                &fixture.state.nicknames,
                &mut channel,
                operation,
                &target,
                role,
            );
        }
        assert_eq!(
            channel.role_grants.get(&fixture.owner_account),
            Some(&Role::Administrator)
        );
        assert_eq!(
            channel.role_grants.get(&fixture.member_account),
            Some(&Role::Owner)
        );
        channel.validate()?;

        channel.memberships.insert(
            fixture.outsider.user_id,
            Membership::new(fixture.outsider.user_id, None, Role::Member),
        );
        validate_mode_vector(
            &fixture.state,
            &channel,
            fixture.member.user_id,
            &[ModeChange::Role {
                operation: ModeOperation::Add,
                target: fixture.outsider.nickname.clone(),
                role: Role::Voice,
            }],
            &[],
        )?;

        channel.history = HistoryPolicy::OneHour;
        assert_eq!(
            validate_mode_vector(
                &fixture.state,
                &channel,
                fixture.member.user_id,
                &[ModeChange::Visibility {
                    operation: ModeOperation::Add,
                    mode: VisibilityMode::Unlisted,
                }],
                &[],
            ),
            Err(DomainError::BadState)
        );
    }

    {
        let mut fixture = fixture()?;
        let channel = fixture
            .state
            .channels
            .get_mut(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        for index in 0..crate::model::MAX_MASK_ENTRIES_PER_LIST {
            let index = u64::try_from(index).map_err(|_| DomainError::Overflow)?;
            let mut raw = [0_u8; 16];
            raw[..8].copy_from_slice(&index.to_be_bytes());
            channel.bans.push(crate::ListEntry::new(
                EntryId::from_bytes(raw),
                TypedMask::parse(&format!("$n:bounded{index}"))?,
                fixture.owner.principal(),
                UtcSecond::from_unix_seconds(10),
            ));
        }
        let first_mask = || TypedMask::parse("$n:bounded0");
        let channel = fixture
            .state
            .channels
            .get(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?;
        validate_mode_vector(
            &fixture.state,
            channel,
            fixture.owner.user_id,
            &[
                ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$n:temporary")?,
                },
                ModeChange::RemoveMask {
                    list: MaskList::Ban,
                    mask: first_mask()?,
                },
            ],
            &[EntryId::from_bytes([0xff_u8; 16])],
        )?;
        validate_mode_vector(
            &fixture.state,
            channel,
            fixture.owner.user_id,
            &[
                ModeChange::RemoveMask {
                    list: MaskList::Ban,
                    mask: first_mask()?,
                },
                ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: first_mask()?,
                },
            ],
            &[EntryId::from_bytes([0xfe_u8; 16])],
        )?;
    }
    Ok(())
}

#[test]
fn remaining_mode_and_request_helpers_cover_successful_fallthroughs() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let mut channel = fixture
        .state
        .channels
        .remove(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    let duplicate_mask = TypedMask::parse("$n:duplicate-mask")?;
    channel.bans.push(crate::ListEntry::new(
        EntryId::from_bytes(bytes(250)),
        duplicate_mask,
        fixture.owner.principal(),
        UtcSecond::from_unix_seconds(10),
    ));
    assert_eq!(
        validate_mode_change(
            &fixture.state,
            &channel,
            Role::Owner,
            Some(fixture.owner_account),
            &ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:duplicate-mask")?,
            },
        ),
        Ok(())
    );
    assert_eq!(
        validate_mode_change(
            &fixture.state,
            &channel,
            Role::Owner,
            Some(fixture.owner_account),
            &ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            },
        ),
        Ok(())
    );
    assert_eq!(
        validate_mode_change(
            &fixture.state,
            &channel,
            Role::Operator,
            Some(fixture.owner_account),
            &ModeChange::Moderated(true),
        ),
        Ok(())
    );
    assert_eq!(
        validate_mode_change(
            &fixture.state,
            &channel,
            Role::HalfOperator,
            Some(fixture.owner_account),
            &ModeChange::MemberLimit(Some(10)),
        ),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        validate_mode_change(
            &fixture.state,
            &channel,
            Role::Operator,
            Some(fixture.owner_account),
            &ModeChange::MemberLimit(Some(10)),
        ),
        Ok(())
    );
    assert_eq!(
        validate_mode_change(
            &fixture.state,
            &channel,
            Role::Operator,
            Some(fixture.owner_account),
            &ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$q:$n:quiet-success")?,
            },
        ),
        Ok(())
    );
    channel.exceptions.push(crate::ListEntry::new(
        EntryId::from_bytes(bytes(251)),
        TypedMask::parse("$n:removable")?,
        fixture.owner.principal(),
        UtcSecond::from_unix_seconds(10),
    ));
    assert_eq!(
        validate_mode_change(
            &fixture.state,
            &channel,
            Role::HalfOperator,
            Some(fixture.owner_account),
            &ModeChange::RemoveMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:removable")?,
            },
        ),
        Ok(())
    );
    assert_eq!(
        validate_role_change(
            &fixture.state,
            &channel,
            Role::Owner,
            ModeOperation::Add,
            &fixture.member.nickname,
            Role::Voice,
        ),
        Ok(())
    );
    channel
        .memberships
        .get_mut(&fixture.member.user_id)
        .ok_or(DomainError::InvariantViolation)?
        .effective_role = Role::Voice;
    assert_eq!(
        validate_role_change(
            &fixture.state,
            &channel,
            Role::Owner,
            ModeOperation::Remove,
            &fixture.member.nickname,
            Role::Voice,
        ),
        Ok(())
    );
    assert_eq!(
        validate_role_change(
            &fixture.state,
            &channel,
            Role::Owner,
            ModeOperation::Remove,
            &fixture.member.nickname,
            Role::Operator,
        ),
        Err(DomainError::RoleNotHeld)
    );
    channel
        .memberships
        .get_mut(&fixture.member.user_id)
        .ok_or(DomainError::InvariantViolation)?
        .effective_role = Role::Member;
    assert_eq!(
        validate_role_change(
            &fixture.state,
            &channel,
            Role::Owner,
            ModeOperation::Remove,
            &fixture.member.nickname,
            Role::Member,
        ),
        Err(DomainError::InvalidArgument)
    );
    assert_eq!(
        validate_role_vector_final(&fixture.state, &channel, &[ModeChange::Moderated(true)],),
        Ok(())
    );
    apply_role_change(
        &fixture.state.nicknames,
        &mut channel,
        ModeOperation::Add,
        &fixture.member.nickname,
        Role::Voice,
    );
    assert_eq!(channel.role_of(fixture.member.user_id), Some(Role::Voice));

    let mut requests = Vec::new();
    mode_requests(&[ModeChange::Moderated(true)], &mut requests)?;
    assert!(requests.is_empty());
    mode_requests(
        &[ModeChange::AddMask {
            list: MaskList::Exception,
            mask: TypedMask::parse("$n:request")?,
        }],
        &mut requests,
    )?;
    assert_eq!(requests.len(), 2);
    let mut message_inputs = Vec::new();
    message_requests(2, &mut message_inputs)?;
    assert_eq!(message_inputs.len(), 3);
    Ok(())
}

#[test]
fn registered_role_removal_updates_grants_and_ignores_nonmembers() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let nicknames = fixture.state.nicknames.clone();
    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.persistence = PersistencePolicy::Registered;
    channel
        .role_grants
        .insert(fixture.owner_account, Role::Owner);
    channel
        .role_grants
        .insert(fixture.member_account, Role::Voice);
    for membership in channel.memberships.values_mut() {
        let Some(account_id) = membership.account_id else {
            continue;
        };
        membership.session_role = Role::Member;
        membership.effective_role = channel
            .role_grants
            .get(&account_id)
            .copied()
            .unwrap_or(Role::Member);
    }

    let removal = ModeChange::Role {
        operation: ModeOperation::Remove,
        target: fixture.member.nickname.clone(),
        role: Role::Voice,
    };
    assert_eq!(
        validate_role_vector_final(
            &fixture.state,
            fixture
                .state
                .channels
                .get(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?,
            std::slice::from_ref(&removal),
        ),
        Ok(())
    );

    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    apply_role_change(
        &nicknames,
        channel,
        ModeOperation::Remove,
        &fixture.member.nickname,
        Role::Voice,
    );
    apply_role_change(
        &nicknames,
        channel,
        ModeOperation::Add,
        &fixture.outsider.nickname,
        Role::Voice,
    );
    assert!(!channel.role_grants.contains_key(&fixture.member_account));
    Ok(())
}

#[test]
fn mask_list_entries_record_the_operator_that_added_them() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let state = &mut fixture.state;
    let channel = state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::NotFound)?;
    let membership = channel
        .memberships
        .get_mut(&fixture.member.user_id)
        .ok_or(DomainError::NotFound)?;
    membership.session_role = Role::Operator;
    membership.effective_role = Role::Operator;
    let command = CanonicalCommand::mode(
        fixture.name.clone(),
        vec![ModeChange::AddMask {
            list: MaskList::Ban,
            mask: TypedMask::parse("$n:troll")?,
        }],
    )?;
    let authorized = state
        .authorize(envelope(&fixture.member, state.revision, command))
        .map_err(|failure| failure.error())?;
    let inputs = ExternalInputs {
        utc_now: Some(UtcMillisecond::from_unix_milliseconds(20_000)),
        entry_ids: vec![EntryId::from_bytes(bytes(90))],
        ..ExternalInputs::default()
    };
    let plan = mutation_of(state.plan_authorized(authorized, Some(inputs))?)?;
    state.apply(plan)?;
    let entry = state
        .channel(fixture.channel_id)
        .and_then(|channel| channel.mask_list(MaskList::Ban).first())
        .ok_or(DomainError::NotFound)?;
    assert_eq!(entry.setter(), Principal::Account(fixture.member_account));
    assert_ne!(entry.setter(), Principal::Account(fixture.owner_account));
    assert_eq!(entry.created_at(), UtcSecond::from_unix_seconds(20));
    Ok(())
}

#[test]
fn user_modes_and_channel_privacy_cover_each_outcome() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    for (session, refusal) in [
        (&fixture.owner, None),
        (&fixture.member, Some(DomainError::Forbidden)),
    ] {
        let command = CanonicalCommand::user_mode_query(session.nickname.clone());
        let authorized =
            fixture
                .state
                .authorize(envelope(&fixture.owner, fixture.state.revision, command));
        assert_eq!(authorized.err().map(|failure| failure.error()), refusal);
    }

    fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .visibility = Visibility::Unlisted;
    assert_eq!(
        fixture
            .state
            .privacy_safe_channel(&fixture.outsider, &fixture.name)
            .err(),
        Some(DomainError::SecretUnavailable)
    );
    assert!(
        fixture
            .state
            .privacy_safe_channel(&fixture.owner, &fixture.name)
            .is_ok()
    );

    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.visibility = Visibility::Listed;
    channel.modes.topic_protected = false;
    assert_eq!(
        fixture
            .state
            .require_channel_role(&fixture.outsider, &fixture.name, Role::Member),
        Err(DomainError::Forbidden)
    );
    assert_eq!(
        fixture
            .state
            .authorize_topic_change(&fixture.member, &fixture.name),
        Ok(())
    );

    fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .persistence = PersistencePolicy::Registered;
    assert_eq!(
        fixture
            .state
            .validate_account_deletion_roles(fixture.owner_account),
        Ok(())
    );
    Ok(())
}
