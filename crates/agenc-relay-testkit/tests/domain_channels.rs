#![forbid(unsafe_code)]

//! Channel, projection, history, and moderation tests.

use std::error::Error;

use agenc_relay_domain::{
    CanonicalCommand, ChannelCommand, ChannelNameValue, ChannelTarget, DomainError,
    ExternalInputRequest, ExternalInputs, HistoryPolicy, MAX_CHANNELS_PER_SESSION, MaskList,
    ModeChange, ModeOperation, ModerationAction, ModerationReasonCode, NicknameValue, PlanDecision,
    PresenceProjection, ProjectionDecision, Role, SanctionRequest, StorageClass, VisibilityMode,
};
use agenc_relay_testkit::{
    DomainTestIdentity, apply_command, apply_plan, bytes, channel_id, create_account, open_session,
    plan, registered_admission,
};
use agenc_relay_types::{EntryId, TypedMask, UserId, UtcSecond};

fn join_new(
    state: &mut agenc_relay_domain::DomainState,
    identity: DomainTestIdentity,
    name: &str,
    id_seed: u8,
) -> Result<(), DomainError> {
    let admission = registered_admission(identity.user_id)?;
    let make_command = || {
        CanonicalCommand::join(vec![ChannelTarget::new(
            ChannelNameValue::parse(name)?,
            false,
        )])
    };
    let decision = plan(state, identity, make_command()?, &admission, None)?;
    let PlanDecision::NeedsExternal(requests) = decision else {
        return Err(DomainError::BadState);
    };
    if requests.len() != 2
        || requests.first()
            != Some(&ExternalInputRequest::UtcNow {
                request_sequence: 0,
            })
        || requests.get(1).map(|request| request.request_sequence()) != Some(1)
    {
        return Err(DomainError::ExternalInputMismatch);
    }
    apply_command(
        state,
        identity,
        make_command()?,
        &admission,
        Some(ExternalInputs {
            utc_now: Some(UtcSecond::from_unix_seconds(1_700_100_000)),
            channel_ids: vec![channel_id(id_seed)],
            ..ExternalInputs::default()
        }),
    )?;
    Ok(())
}

fn join_existing(
    state: &mut agenc_relay_domain::DomainState,
    identity: DomainTestIdentity,
    name: &str,
) -> Result<(), DomainError> {
    let admission = registered_admission(identity.user_id)?;
    apply_command(
        state,
        identity,
        CanonicalCommand::join(vec![ChannelTarget::new(
            ChannelNameValue::parse(name)?,
            false,
        )])?,
        &admission,
        Some(ExternalInputs {
            utc_now: Some(UtcSecond::from_unix_seconds(1_700_100_001)),
            ..ExternalInputs::default()
        }),
    )?;
    Ok(())
}

#[test]
fn channel_recreation_roles_and_secret_projection_obey_current_instance()
-> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let (owner_account, owner_account_generation) = create_account(&mut state, 10, 3)?;
    let owner = open_session(
        &mut state,
        10,
        "ChannelOwner",
        Some((owner_account, owner_account_generation)),
    )?;
    let member = open_session(&mut state, 11, "ChannelMember", None)?;
    let outsider = open_session(&mut state, 12, "ChannelOutsider", None)?;
    let name = ChannelNameValue::parse("#recreated")?;
    let first_id = channel_id(20);

    join_new(&mut state, owner, name.presentation(), 20)?;
    join_existing(&mut state, member, name.presentation())?;
    assert_eq!(
        state
            .channel(first_id)
            .ok_or("channel is missing")?
            .role_of(owner.user_id),
        Some(Role::Owner)
    );

    let owner_admission = registered_admission(owner.user_id)?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::mode(
            name.clone(),
            vec![ModeChange::Role {
                operation: ModeOperation::Add,
                target: agenc_relay_domain::NicknameValue::parse("ChannelMember")?,
                role: Role::HalfOperator,
            }],
        )?,
        &owner_admission,
        None,
    )?;
    let member_admission = registered_admission(member.user_id)?;
    apply_command(
        &mut state,
        member,
        CanonicalCommand::mode(name.clone(), vec![ModeChange::TopicProtected(false)])?,
        &member_admission,
        None,
    )?;
    assert!(
        !state
            .channel(first_id)
            .ok_or("channel is missing")?
            .modes()
            .topic_protected
    );

    apply_command(
        &mut state,
        owner,
        CanonicalCommand::mode(
            name.clone(),
            vec![ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            }],
        )?,
        &owner_admission,
        None,
    )?;
    assert!(matches!(
        state.project_channel(outsider.user_id, first_id)?,
        ProjectionDecision::Hidden
    ));
    assert!(matches!(
        state.project_channel(outsider.user_id, channel_id(99))?,
        ProjectionDecision::Hidden
    ));
    assert!(state.project_channel_list()?.is_empty());
    assert!(matches!(
        state.project_session(outsider.user_id, owner.user_id),
        ProjectionDecision::Hidden
    ));
    assert_eq!(
        state.project_presence(outsider.user_id, owner.user_id),
        PresenceProjection::Absent
    );
    assert_eq!(
        state.project_presence(outsider.user_id, UserId::from_bytes([255; 16])),
        PresenceProjection::Absent
    );
    let ProjectionDecision::Visible(channel) = state.project_channel(member.user_id, first_id)?
    else {
        return Err("member could not project the secret channel".into());
    };
    assert_eq!(channel.members().len(), 2);

    apply_command(
        &mut state,
        member,
        CanonicalCommand::part(vec![name.clone()], None)?,
        &member_admission,
        None,
    )?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::part(vec![name.clone()], None)?,
        &owner_admission,
        None,
    )?;
    assert!(state.channel(first_id).is_none());
    assert!(state.resolve_channel(&name).is_none());

    join_new(&mut state, owner, name.presentation(), 21)?;
    assert_eq!(state.resolve_channel(&name), Some(channel_id(21)));
    assert!(state.channel(first_id).is_none());
    state.validate()?;
    Ok(())
}

#[test]
fn a_registered_channel_accepts_history_and_a_durable_account_ban() -> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let (owner_account, owner_account_generation) = create_account(&mut state, 30, 4)?;
    let owner = open_session(
        &mut state,
        30,
        "PolicyOwner",
        Some((owner_account, owner_account_generation)),
    )?;
    let (member_account, member_account_generation) = create_account(&mut state, 31, 5)?;
    let member = open_session(
        &mut state,
        31,
        "PolicyMember",
        Some((member_account, member_account_generation)),
    )?;
    let name = ChannelNameValue::parse("#policy")?;
    let instance = channel_id(40);
    join_new(&mut state, owner, name.presentation(), 40)?;
    join_existing(&mut state, member, name.presentation())?;
    let owner_admission = registered_admission(owner.user_id)?;

    apply_command(
        &mut state,
        owner,
        CanonicalCommand::channel(ChannelCommand::Register(instance)),
        &owner_admission,
        None,
    )?;
    for policy in [HistoryPolicy::OneHour, HistoryPolicy::Off] {
        apply_command(
            &mut state,
            owner,
            CanonicalCommand::channel(ChannelCommand::History(instance, policy)),
            &owner_admission,
            None,
        )?;
        let channel = state
            .channel(instance)
            .ok_or("registered channel is missing")?;
        assert_eq!(channel.history_policy(), policy);
        assert_eq!(
            channel.persistence_policy(),
            agenc_relay_domain::PersistencePolicy::Registered
        );
    }

    apply_command(
        &mut state,
        owner,
        CanonicalCommand::kick(name, vec![NicknameValue::parse("PolicyMember")?], None)?,
        &owner_admission,
        None,
    )?;
    let sanction = state.plan_sanction(SanctionRequest {
        actor_user_id: owner.user_id,
        target: agenc_relay_domain::Principal::Account(member_account),
        channel_id: Some(instance),
        action: ModerationAction::Ban,
        reason_code: ModerationReasonCode::ChannelPolicy,
        reason: None,
        created_at: UtcSecond::from_unix_seconds(1_700_200_001),
        expires_at: None,
    })?;
    assert_eq!(sanction.storage_class(), StorageClass::Durable);
    apply_plan(&mut state, sanction)?;
    assert_eq!(state.sanction_count(), 1);
    assert_eq!(
        state
            .sanctions()
            .next()
            .ok_or("sanction is missing")?
            .reason_code(),
        ModerationReasonCode::ChannelPolicy
    );
    state.validate()?;
    Ok(())
}

#[test]
fn a_session_cannot_switch_directly_from_one_account_to_another() -> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let (owner_account, owner_generation) = create_account(&mut state, 32, 6)?;
    let owner = open_session(
        &mut state,
        32,
        "SwitchingOwner",
        Some((owner_account, owner_generation)),
    )?;
    let replacement = create_account(&mut state, 33, 7)?;
    join_new(&mut state, owner, "#account-switch", 42)?;

    let state_revision = state.revision();
    let session_generation = state
        .session(owner.user_id)
        .ok_or("owner session is missing")?
        .generation();
    for account in [replacement, (owner_account, owner_generation)] {
        assert_eq!(
            state
                .plan_session_account_switch(owner.user_id, session_generation, Some(account))
                .err(),
            Some(DomainError::BadState)
        );
    }
    assert_eq!(state.revision(), state_revision);
    let unchanged = state
        .session(owner.user_id)
        .ok_or("owner session is missing after rejected account switches")?;
    assert_eq!(unchanged.account_id(), Some(owner_account));
    assert_eq!(unchanged.generation(), session_generation);
    state.validate()?;
    Ok(())
}

#[test]
fn mode_vectors_reject_duplicate_singletons_and_quiet_lists_are_typed() -> Result<(), Box<dyn Error>>
{
    let duplicate = CanonicalCommand::mode(
        ChannelNameValue::parse("#duplicate")?,
        vec![
            ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            },
            ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Secret,
            },
        ],
    );
    assert_eq!(duplicate.err(), Some(DomainError::InvalidArgument));

    let quiet = agenc_relay_types::TypedMask::parse("$q:$n:*spam*")?;
    assert!(matches!(
        ModeChange::AddMask {
            list: MaskList::Ban,
            mask: quiet,
        },
        ModeChange::AddMask {
            list: MaskList::Ban,
            ..
        }
    ));
    Ok(())
}

fn apply_modes(
    state: &mut agenc_relay_domain::DomainState,
    identity: DomainTestIdentity,
    name: &str,
    changes: Vec<ModeChange>,
) -> Result<(), DomainError> {
    apply_command(
        state,
        identity,
        CanonicalCommand::mode(ChannelNameValue::parse(name)?, changes)?,
        &registered_admission(identity.user_id)?,
        None,
    )?;
    Ok(())
}

fn apply_mask_modes(
    state: &mut agenc_relay_domain::DomainState,
    identity: DomainTestIdentity,
    name: &str,
    changes: Vec<ModeChange>,
    entry_ids: Vec<EntryId>,
) -> Result<(), DomainError> {
    apply_command(
        state,
        identity,
        CanonicalCommand::mode(ChannelNameValue::parse(name)?, changes)?,
        &registered_admission(identity.user_id)?,
        Some(ExternalInputs {
            utc_now: Some(UtcSecond::from_unix_seconds(1_720_000_010)),
            entry_ids,
            ..ExternalInputs::default()
        }),
    )?;
    Ok(())
}

#[test]
fn mask_value_removal_checks_authority_before_lookup_and_preserves_ordered_batches()
-> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let account = create_account(&mut state, 61, 1)?;
    let owner = open_session(&mut state, 61, "MaskOwner", Some(account))?;
    let outsider = open_session(&mut state, 62, "MaskOutsider", None)?;
    let name = "#private-masks";
    join_new(&mut state, owner, name, 61)?;
    apply_modes(
        &mut state,
        owner,
        name,
        vec![ModeChange::Visibility {
            operation: ModeOperation::Add,
            mode: VisibilityMode::Secret,
        }],
    )?;
    for channel in [name, "#absent"] {
        for mask in ["$n:blocked", "$n:absent"] {
            let command = CanonicalCommand::mode(
                ChannelNameValue::parse(channel)?,
                vec![ModeChange::RemoveMaskValue {
                    list: MaskList::Ban,
                    mask: TypedMask::parse(mask)?,
                }],
            )?;
            assert_eq!(
                plan(
                    &state,
                    outsider,
                    command,
                    &registered_admission(outsider.user_id)?,
                    None
                )
                .err(),
                Some(DomainError::SecretUnavailable)
            );
        }
    }
    apply_mask_modes(
        &mut state,
        owner,
        name,
        vec![
            ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:blocked")?,
            },
            ModeChange::RemoveMaskValue {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:blocked")?,
            },
        ],
        vec![EntryId::from_bytes(bytes(61))],
    )?;
    assert!(
        state
            .channel(channel_id(61))
            .ok_or("missing channel")?
            .mask_list(MaskList::Ban)
            .is_empty()
    );
    apply_mask_modes(
        &mut state,
        owner,
        name,
        vec![ModeChange::AddMask {
            list: MaskList::Ban,
            mask: TypedMask::parse("$n:blocked")?,
        }],
        vec![EntryId::from_bytes(bytes(62))],
    )?;
    let entries = state
        .channel(channel_id(61))
        .ok_or("missing channel")?
        .mask_list(MaskList::Ban);
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries.first().ok_or("missing mask")?.entry_id(),
        EntryId::from_bytes(bytes(62))
    );
    let invalid_batch = CanonicalCommand::mode(
        ChannelNameValue::parse(name)?,
        vec![
            ModeChange::RemoveMaskValue {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:blocked")?,
            },
            ModeChange::RemoveMaskValue {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:absent")?,
            },
        ],
    )?;
    assert_eq!(
        plan(
            &state,
            owner,
            invalid_batch,
            &registered_admission(owner.user_id)?,
            None
        )
        .err(),
        Some(DomainError::InvalidArgument)
    );
    assert_eq!(
        state
            .channel(channel_id(61))
            .ok_or("missing channel")?
            .mask_list(MaskList::Ban)
            .len(),
        1
    );
    apply_modes(
        &mut state,
        owner,
        name,
        vec![ModeChange::RemoveMaskValue {
            list: MaskList::Ban,
            mask: TypedMask::parse("$n:blocked")?,
        }],
    )?;
    assert!(
        state
            .channel(channel_id(61))
            .ok_or("missing channel")?
            .mask_list(MaskList::Ban)
            .is_empty()
    );
    state.validate()?;
    Ok(())
}

#[test]
fn ordered_mask_removals_resolve_the_right_value_and_list_among_uncommitted_additions()
-> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let account = create_account(&mut state, 70, 1)?;
    let owner = open_session(&mut state, 70, "ListOwner", Some(account))?;
    let name = "#lists";
    join_new(&mut state, owner, name, 70)?;
    apply_mask_modes(
        &mut state,
        owner,
        name,
        vec![
            ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:same")?,
            },
            ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:other")?,
            },
            ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:same")?,
            },
            ModeChange::RemoveMaskValue {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:same")?,
            },
        ],
        vec![
            EntryId::from_bytes(bytes(71)),
            EntryId::from_bytes(bytes(72)),
            EntryId::from_bytes(bytes(73)),
        ],
    )?;
    let channel = state.channel(channel_id(70)).ok_or("missing channel")?;
    assert_eq!(channel.mask_list(MaskList::Ban).len(), 1);
    assert_eq!(channel.mask_list(MaskList::Exception).len(), 1);
    assert_eq!(
        channel
            .mask_list(MaskList::Ban)
            .first()
            .ok_or("missing ban")?
            .entry_id(),
        EntryId::from_bytes(bytes(72))
    );
    assert_eq!(
        channel
            .mask_list(MaskList::Exception)
            .first()
            .ok_or("missing exception")?
            .entry_id(),
        EntryId::from_bytes(bytes(71))
    );
    state.validate()?;
    Ok(())
}

// PRV-01: quiet-mask authority is determined from the request before entry lookup.
#[test]
fn quiet_mask_value_removal_checks_operator_role_even_when_the_entry_is_absent()
-> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let account = create_account(&mut state, 64, 1)?;
    let owner = open_session(&mut state, 64, "QuietOwner", Some(account))?;
    let half = open_session(&mut state, 65, "Half", None)?;
    let name = "#quiet";
    join_new(&mut state, owner, name, 64)?;
    join_existing(&mut state, half, name)?;
    apply_modes(
        &mut state,
        owner,
        name,
        vec![ModeChange::Role {
            operation: ModeOperation::Add,
            target: agenc_relay_domain::NicknameValue::parse("Half")?,
            role: Role::HalfOperator,
        }],
    )?;
    apply_mask_modes(
        &mut state,
        owner,
        name,
        vec![ModeChange::AddMask {
            list: MaskList::Ban,
            mask: TypedMask::parse("$q:$n:blocked")?,
        }],
        vec![EntryId::from_bytes(bytes(66))],
    )?;
    for mask in ["$q:$n:blocked", "$q:$n:absent"] {
        let command = CanonicalCommand::mode(
            ChannelNameValue::parse(name)?,
            vec![ModeChange::RemoveMaskValue {
                list: MaskList::Ban,
                mask: TypedMask::parse(mask)?,
            }],
        )?;
        assert_eq!(
            plan(
                &state,
                half,
                command,
                &registered_admission(half.user_id)?,
                None
            )
            .err(),
            Some(DomainError::Forbidden)
        );
    }
    assert_eq!(
        state
            .channel(channel_id(64))
            .ok_or("missing channel")?
            .mask_list(MaskList::Ban)
            .len(),
        1
    );
    apply_modes(
        &mut state,
        owner,
        name,
        vec![ModeChange::RemoveMaskValue {
            list: MaskList::Ban,
            mask: TypedMask::parse("$q:$n:blocked")?,
        }],
    )?;
    assert!(
        state
            .channel(channel_id(64))
            .ok_or("missing channel")?
            .mask_list(MaskList::Ban)
            .is_empty()
    );
    state.validate()?;
    Ok(())
}

#[test]
fn session_channel_limit_rejects_the_next_public_join() -> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let (account, account_generation) = create_account(&mut state, 40, 1)?;
    let identity = open_session(
        &mut state,
        40,
        "ChannelLimitOwner",
        Some((account, account_generation)),
    )?;

    for index in 0..MAX_CHANNELS_PER_SESSION {
        join_new(
            &mut state,
            identity,
            &format!("#channel-limit-{index}"),
            u8::try_from(index)?,
        )?;
    }
    assert_eq!(state.channel_count(), MAX_CHANNELS_PER_SESSION);
    assert_eq!(
        apply_command(
            &mut state,
            identity,
            CanonicalCommand::join(vec![ChannelTarget::new(
                ChannelNameValue::parse("#channel-limit-overflow")?,
                false,
            )])?,
            &registered_admission(identity.user_id)?,
            Some(ExternalInputs {
                utc_now: Some(UtcSecond::from_unix_seconds(1_720_000_001)),
                channel_ids: vec![channel_id(0)],
                ..ExternalInputs::default()
            }),
        )
        .err(),
        Some(DomainError::BadState)
    );
    state.validate()?;
    Ok(())
}

#[test]
fn history_needs_a_registered_shared_channel_and_departures_need_a_member()
-> Result<(), Box<dyn Error>> {
    let mut state = agenc_relay_domain::DomainState::new()?;
    let owner_account = create_account(&mut state, 20, 1)?;
    let owner = open_session(&mut state, 20, "GuardOwner", Some(owner_account))?;
    let member = open_session(&mut state, 21, "GuardMember", None)?;
    let owner_admission = registered_admission(owner.user_id)?;

    join_new(&mut state, owner, "#ephemeral", 23)?;
    join_new(&mut state, owner, "&local", 24)?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::channel(ChannelCommand::Register(channel_id(24))),
        &owner_admission,
        None,
    )?;
    for channel in [channel_id(23), channel_id(24)] {
        assert_eq!(
            plan(
                &state,
                owner,
                CanonicalCommand::channel(ChannelCommand::History(channel, HistoryPolicy::OneHour)),
                &owner_admission,
                None,
            )
            .err(),
            Some(DomainError::BadState)
        );
    }

    let name = ChannelNameValue::parse("#ephemeral")?;
    let part = || CanonicalCommand::part(vec![name.clone()], None);
    join_existing(&mut state, member, name.presentation())?;
    let member_admission = registered_admission(member.user_id)?;
    apply_command(&mut state, member, part()?, &member_admission, None)?;
    let PlanDecision::Rejected(rejected) = plan(&state, member, part()?, &member_admission, None)?
    else {
        return Err("a session left a channel twice".into());
    };
    assert_eq!(
        rejected.failures().first().map(|failure| failure.error()),
        Some(DomainError::Forbidden)
    );
    assert_eq!(
        apply_command(
            &mut state,
            owner,
            CanonicalCommand::kick(
                name.clone(),
                vec![NicknameValue::parse("GuardMember")?],
                None,
            )?,
            &owner_admission,
            None,
        )
        .err(),
        Some(DomainError::BadState)
    );
    state.validate()?;
    Ok(())
}

#[test]
fn ordered_mode_vectors_cover_visibility_and_mask_delta_outcomes() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        CanonicalCommand::mode(
            ChannelNameValue::parse("#invalid-zero-limit")?,
            vec![ModeChange::MemberLimit(Some(0))],
        )
        .err(),
        Some(DomainError::InvalidArgument)
    );
    let mut state = agenc_relay_domain::DomainState::new()?;
    let (owner_account, owner_generation) = create_account(&mut state, 30, 1)?;
    let owner = open_session(
        &mut state,
        30,
        "ModeGuardOwner",
        Some((owner_account, owner_generation)),
    )?;
    let name = "#mode-guard-coverage";
    let channel = channel_id(30);
    join_new(&mut state, owner, name, 30)?;

    apply_modes(
        &mut state,
        owner,
        name,
        vec![ModeChange::Visibility {
            operation: ModeOperation::Remove,
            mode: VisibilityMode::Secret,
        }],
    )?;
    apply_modes(
        &mut state,
        owner,
        name,
        vec![
            ModeChange::Visibility {
                operation: ModeOperation::Add,
                mode: VisibilityMode::Unlisted,
            },
            ModeChange::Visibility {
                operation: ModeOperation::Remove,
                mode: VisibilityMode::Unlisted,
            },
        ],
    )?;

    let ban_a = TypedMask::parse("$n:mask-a")?;
    let ban_b = TypedMask::parse("$n:mask-b")?;
    let exception = TypedMask::parse("$n:mask-c")?;
    let first = EntryId::from_bytes(bytes(31));
    let second = EntryId::from_bytes(bytes(32));
    let third = EntryId::from_bytes(bytes(33));
    apply_mask_modes(
        &mut state,
        owner,
        name,
        vec![
            ModeChange::AddMask {
                list: MaskList::Ban,
                mask: ban_a,
            },
            ModeChange::AddMask {
                list: MaskList::Ban,
                mask: ban_b,
            },
            ModeChange::AddMask {
                list: MaskList::Exception,
                mask: exception,
            },
        ],
        vec![first, second, third],
    )?;
    assert_eq!(
        plan(
            &state,
            owner,
            CanonicalCommand::mode(
                ChannelNameValue::parse(name)?,
                vec![
                    ModeChange::AddMask {
                        list: MaskList::Ban,
                        mask: TypedMask::parse("$n:wrong-list")?,
                    },
                    ModeChange::RemoveMask {
                        list: MaskList::Exception,
                        entry_id: EntryId::from_bytes(bytes(34)),
                    },
                ],
            )?,
            &registered_admission(owner.user_id)?,
            Some(ExternalInputs {
                utc_now: Some(UtcSecond::from_unix_seconds(1_720_000_011)),
                entry_ids: vec![EntryId::from_bytes(bytes(34))],
                ..ExternalInputs::default()
            }),
        )
        .err(),
        Some(DomainError::InvalidArgument)
    );
    assert_eq!(
        plan(
            &state,
            owner,
            CanonicalCommand::mode(
                ChannelNameValue::parse(name)?,
                vec![ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse("$n:mask-a")?,
                }],
            )?,
            &registered_admission(owner.user_id)?,
            Some(ExternalInputs {
                utc_now: Some(UtcSecond::from_unix_seconds(1_720_000_011)),
                entry_ids: vec![EntryId::from_bytes(bytes(34))],
                ..ExternalInputs::default()
            }),
        )
        .err(),
        Some(DomainError::InvalidArgument)
    );

    let replacement = EntryId::from_bytes(bytes(35));
    apply_mask_modes(
        &mut state,
        owner,
        name,
        vec![
            ModeChange::RemoveMask {
                list: MaskList::Ban,
                entry_id: first,
            },
            ModeChange::RemoveMask {
                list: MaskList::Exception,
                entry_id: third,
            },
            ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:mask-a")?,
            },
        ],
        vec![replacement],
    )?;
    let transient = EntryId::from_bytes(bytes(36));
    apply_mask_modes(
        &mut state,
        owner,
        name,
        vec![
            ModeChange::AddMask {
                list: MaskList::Exception,
                mask: TypedMask::parse("$n:mask-d")?,
            },
            ModeChange::RemoveMask {
                list: MaskList::Exception,
                entry_id: transient,
            },
        ],
        vec![transient],
    )?;
    apply_modes(
        &mut state,
        owner,
        name,
        vec![
            ModeChange::RemoveMask {
                list: MaskList::Ban,
                entry_id: second,
            },
            ModeChange::RemoveMask {
                list: MaskList::Ban,
                entry_id: replacement,
            },
        ],
    )?;

    apply_command(
        &mut state,
        owner,
        CanonicalCommand::channel(ChannelCommand::Register(channel)),
        &registered_admission(owner.user_id)?,
        None,
    )?;
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::channel(ChannelCommand::History(channel, HistoryPolicy::OneHour)),
        &registered_admission(owner.user_id)?,
        None,
    )?;
    apply_modes(&mut state, owner, name, vec![ModeChange::Moderated(true)])?;
    assert_eq!(
        plan(
            &state,
            owner,
            CanonicalCommand::channel(ChannelCommand::Register(channel)),
            &registered_admission(owner.user_id)?,
            None,
        )
        .err(),
        Some(DomainError::BadState)
    );
    assert_eq!(
        plan(
            &state,
            owner,
            CanonicalCommand::mode(
                ChannelNameValue::parse(name)?,
                vec![ModeChange::Visibility {
                    operation: ModeOperation::Add,
                    mode: VisibilityMode::Unlisted,
                }],
            )?,
            &registered_admission(owner.user_id)?,
            None,
        )
        .err(),
        Some(DomainError::BadState)
    );
    assert_eq!(
        state
            .channel(channel)
            .ok_or("mode coverage channel is missing")?
            .role_of(owner.user_id),
        Some(Role::Owner)
    );
    apply_command(
        &mut state,
        owner,
        CanonicalCommand::part(vec![ChannelNameValue::parse(name)?], None)?,
        &registered_admission(owner.user_id)?,
        None,
    )?;
    assert!(state.channel(channel).is_some());
    state.validate()?;
    Ok(())
}
