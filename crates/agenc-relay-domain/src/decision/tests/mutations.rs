//! What the changes of a plan do to the state.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn mutation_helpers_ignore_missing_targets_without_corrupting_indexes() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let missing_user = UserId::from_bytes(bytes(99));
    let missing_channel = ChannelInstanceId::from_bytes(bytes(99));
    fixture
        .state
        .apply_nick(missing_user, NicknameValue::parse("new")?, Revision::new(2));
    fixture
        .state
        .apply_away(missing_user, None, Revision::new(2));
    fixture.state.apply_display_name(
        missing_user,
        DisplayNameValue::prepare("new")?,
        Revision::new(2),
    );
    fixture.state.apply_join_existing(
        missing_channel,
        Membership::new(missing_user, None, Role::Member),
        None,
        Revision::new(2),
    );
    fixture
        .state
        .apply_part(missing_channel, missing_user, Revision::new(2));
    fixture
        .state
        .apply_close_sessions(&[missing_user], Revision::new(2));
    fixture.state.apply_topic(
        missing_channel,
        ChannelTopic {
            text: TopicText::try_from_str("x", ControlPolicy::RejectAll)?,
            message_id: MessageId::from_bytes(bytes(1)),
            setter: missing_user,
            set_at: UtcSecond::from_unix_seconds(1),
        },
        Revision::new(2),
    );
    fixture
        .state
        .recompute_channel_roles(missing_channel, Revision::new(2));
    fixture.state.apply_account_change(
        account_id(99),
        AccountChange::Presence(PresencePolicy::Public),
        Revision::new(2),
    );
    fixture
        .state
        .apply_account_deletion(account_id(99), Revision::new(2));
    fixture.state.apply_channel_setting(
        ChannelCommand::History(missing_channel, HistoryPolicy::Off),
        Revision::new(2),
    );
    assert_eq!(fixture.state.validate(), Ok(()));
    Ok(())
}

#[test]
fn mutation_application_covers_optional_cleanup_and_destroy_paths() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    let revision = Revision::new(2);
    let invite_id = InviteId::from_bytes(bytes(210));
    let expired_id = InviteId::from_bytes(bytes(211));
    let invite = Invite {
        invite_id,
        target: fixture.outsider.principal(),
        inviter: fixture.owner.user_id,
        creation_revision: revision,
        expires_at: MonotonicTick::from_ticks(100),
        expires_at_utc: UtcSecond::from_unix_seconds(610),
    };
    fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .invites
        .insert(
            expired_id,
            Invite {
                invite_id: expired_id,
                ..invite
            },
        );
    fixture.state.apply_mutation(
        Mutation::CreateInvite {
            channel_id: fixture.channel_id,
            invite,
            replaced: vec![expired_id],
        },
        revision,
    );
    assert!(
        fixture
            .state
            .channels
            .get(&fixture.channel_id)
            .ok_or(DomainError::InvariantViolation)?
            .invites
            .contains_key(&invite_id)
    );
    fixture.state.apply_mutation(
        Mutation::CreateInvite {
            channel_id: ChannelInstanceId::from_bytes(bytes(212)),
            invite: Invite {
                invite_id: InviteId::from_bytes(bytes(212)),
                target: fixture.outsider.principal(),
                inviter: fixture.owner.user_id,
                creation_revision: revision,
                expires_at: MonotonicTick::from_ticks(100),
                expires_at_utc: UtcSecond::from_unix_seconds(610),
            },
            replaced: Vec::new(),
        },
        revision,
    );

    let missing_channel = ChannelInstanceId::from_bytes(bytes(214));
    fixture.state.apply_join_existing(
        fixture.channel_id,
        Membership::new(fixture.outsider.user_id, None, Role::Member),
        Some(invite_id),
        revision,
    );
    fixture
        .state
        .apply_part(fixture.channel_id, fixture.outsider.user_id, revision);
    assert!(fixture.state.channels.contains_key(&fixture.channel_id));

    let temporary_id = ChannelInstanceId::from_bytes(bytes(215));
    let temporary = crate::ChannelState::new_ephemeral(
        temporary_id,
        ChannelNameValue::parse("#temporary")?,
        fixture.outsider.principal(),
        Membership::new(fixture.outsider.user_id, None, Role::Owner),
        UtcSecond::from_unix_seconds(10),
        revision,
    );
    fixture.state.apply_join_new(temporary, revision);
    fixture
        .state
        .apply_part(temporary_id, fixture.outsider.user_id, revision);
    assert!(!fixture.state.channels.contains_key(&temporary_id));

    fixture.state.apply_mode_change(
        missing_channel,
        Principal::Account(fixture.owner_account),
        ModeChange::Moderated(true),
        &mut Vec::<EntryId>::new().into_iter(),
        &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
        None,
    );
    fixture.state.apply_mode_change(
        fixture.channel_id,
        Principal::Account(fixture.owner_account),
        ModeChange::AddMask {
            list: MaskList::Exception,
            mask: TypedMask::parse("$n:no-id")?,
        },
        &mut Vec::<EntryId>::new().into_iter(),
        &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
        None,
    );
    fixture.state.apply_mode_change(
        fixture.channel_id,
        Principal::Account(fixture.owner_account),
        ModeChange::AddMask {
            list: MaskList::Exception,
            mask: TypedMask::parse("$n:with-id")?,
        },
        &mut vec![EntryId::from_bytes(bytes(216))].into_iter(),
        &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
        Some(UtcSecond::from_unix_seconds(20)),
    );
    fixture.state.apply_mode_change(
        fixture.channel_id,
        Principal::Account(fixture.owner_account),
        ModeChange::RemoveMask {
            list: MaskList::Exception,
            mask: TypedMask::parse("$n:with-id")?,
        },
        &mut Vec::<EntryId>::new().into_iter(),
        &mut Vec::<crate::ChannelKeyVerifier>::new().into_iter(),
        None,
    );

    let removed_account = account_id(217);
    fixture.state.accounts.insert(
        removed_account,
        AccountState::new(
            removed_account,
            [1; 32],
            agenc_relay_types::Generation::new(1),
            revision,
        ),
    );
    fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .role_grants
        .insert(removed_account, Role::Voice);
    fixture
        .state
        .apply_account_deletion(removed_account, revision);
    assert!(!fixture.state.accounts.contains_key(&removed_account));

    fixture
        .state
        .apply_close_sessions(&[fixture.member.user_id], revision);
    assert!(!fixture.state.sessions.contains_key(&fixture.member.user_id));
    fixture.state.apply_mutation(Mutation::EventOnly, revision);
    Ok(())
}

#[test]
fn closed_guards_and_missing_mutation_targets_are_observable() -> Result<(), DomainError> {
    let mut fixture = fixture()?;
    assert_eq!(
        fixture
            .state
            .require_channel_role(&fixture.outsider, &fixture.name, Role::HalfOperator,),
        Err(DomainError::Forbidden)
    );

    fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?
        .visibility = Visibility::Unlisted;
    assert_eq!(
        validate_guest_join(
            fixture
                .state
                .channels
                .get(&fixture.channel_id)
                .ok_or(DomainError::InvariantViolation)?,
            fixture.outsider.principal(),
        ),
        Err(DomainError::SecretUnavailable)
    );

    let channel = fixture
        .state
        .channels
        .get_mut(&fixture.channel_id)
        .ok_or(DomainError::InvariantViolation)?;
    channel.visibility = Visibility::Listed;
    channel.modes.moderated = true;
    let member = channel
        .memberships
        .get_mut(&fixture.member.user_id)
        .ok_or(DomainError::InvariantViolation)?;
    member.session_role = Role::Member;
    member.effective_role = Role::Voice;
    assert_eq!(
        fixture.state.authorize_channel_message(
            &fixture.member,
            &fixture.name,
            MessageKind::Privmsg,
        ),
        Ok(())
    );

    assert!(matches!(
        fixture.state.plan_kick(
            fixture.owner.user_id,
            fixture.name.clone(),
            vec![fixture.outsider.nickname.clone()],
        ),
        Ok(PlanDecision::Rejected(_))
    ));

    let missing_user = UserId::from_bytes(bytes(99));
    let missing_channel = ChannelInstanceId::from_bytes(bytes(98));
    let revision = Revision::new(2);
    fixture
        .state
        .apply_monitor(missing_user, MonitorChange::Clear, revision);
    fixture.state.destroy_channel(missing_channel);
    fixture
        .state
        .apply_close_sessions(&[fixture.outsider.user_id], revision);
    fixture
        .state
        .apply_account_deletion(fixture.member_account, revision);
    Ok(())
}

#[test]
fn stale_plans_are_refused() -> Result<(), DomainError> {
    let mut stale_fixture = fixture()?;
    let authorized = stale_fixture
        .state
        .authorize(envelope(
            &stale_fixture.owner,
            stale_fixture.state.revision,
            CanonicalCommand::information(crate::InformationQuery::Motd),
        ))
        .map_err(|failure| failure.error())?;
    stale_fixture.state.revision = Revision::new(2);
    assert_eq!(
        stale_fixture.state.plan_authorized(authorized, None).err(),
        Some(DomainError::StaleRevision)
    );

    let new_account = account_id(93);
    let mut stale_apply = DomainState::new();
    let plan = stale_apply.plan_account_created(AccountState::new(
        new_account,
        [1; 32],
        agenc_relay_types::Generation::new(1),
        Revision::new(0),
    ))?;
    stale_apply.revision = Revision::new(1);
    assert_eq!(
        stale_apply.apply(plan).err(),
        Some(DomainError::StaleRevision)
    );
    Ok(())
}

#[test]
fn nickname_and_display_name_changes_emit_distinct_events() -> Result<(), DomainError> {
    let fixture = fixture()?;
    let nickname = mutation_of(
        fixture
            .state
            .plan_nick(fixture.owner.user_id, NicknameValue::parse("renamed")?)?,
    )?;
    assert_eq!(
        nickname.events(),
        &[DomainEvent::NicknameChanged(fixture.owner.user_id)]
    );
    let display_name = mutation_of(fixture.state.plan_setname(
        fixture.owner.user_id,
        DisplayNameValue::prepare("Renamed Display")?,
    )?)?;
    assert_eq!(
        display_name.events(),
        &[DomainEvent::DisplayNameChanged(fixture.owner.user_id)]
    );
    Ok(())
}

#[test]
fn changes_that_only_live_in_memory_store_nothing() -> Result<(), DomainError> {
    let state = DomainState::new();
    let user_id = UserId::from_bytes([1; 16]);
    let mutations = [
        Mutation::SetMonitor {
            user_id,
            change: MonitorChange::Clear,
        },
        Mutation::EventOnly,
    ];
    for mutation in &mutations {
        assert!(matches!(
            mutation.duplicate_for_projection()?,
            Mutation::EventOnly
        ));
    }
    let effects = state.effects_of(&mutations, &RecipientSet::new(), Revision::new(1))?;
    assert!(effects.durable_writes.is_empty());
    assert!(effects.presence_changes.is_empty());
    assert!(effects.mode_changes.is_empty());
    Ok(())
}
