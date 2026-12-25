//! What the modes, the topic and the lists of a channel look like.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn modes_topics_masks_and_visibility_render_every_closed_shape() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let listed = visible_channel(&fixture.state, fixture.owner.user_id, &fixture.listed)?;
    let modes = channel_mode_text(listed);
    assert!(modes.contains('i'));
    assert!(modes.contains('m'));
    assert!(modes.contains('l'));
    assert!(!modes.contains('t'));
    assert!(modes.contains('k'));
    assert_eq!(
        render_channel_modes("server.test", "owner", listed)?.len(),
        2
    );

    let unlisted = visible_channel(&fixture.state, fixture.owner.user_id, &fixture.unlisted)?;
    assert!(channel_mode_text(unlisted).contains('p'));
    let secret = visible_channel(&fixture.state, fixture.owner.user_id, &fixture.secret)?;
    assert!(channel_mode_text(secret).contains('s'));
    assert_eq!(
        visible_channel(&fixture.state, fixture.outsider.user_id, &fixture.secret).err(),
        Some(RuntimeError::InvalidValue)
    );
    assert_eq!(
        visible_channel(
            &fixture.state,
            fixture.owner.user_id,
            &ChannelNameValue::parse("#missing-render")?,
        )
        .err(),
        Some(RuntimeError::InvalidValue)
    );

    assert_eq!(
        render_mode(
            &fixture.state,
            "server.test",
            "owner",
            fixture.owner.user_id,
            &ModeCommand::UserQuery(agenc_relay_domain::NicknameValue::parse("RenderOwner",)?),
        )?
        .len(),
        1
    );
    assert_eq!(
        render_mode(
            &fixture.state,
            "server.test",
            "owner",
            fixture.owner.user_id,
            &ModeCommand::ChannelQuery(fixture.listed.clone()),
        )?
        .len(),
        2
    );
    for list in [
        MaskList::Ban,
        MaskList::Exception,
        MaskList::InviteException,
    ] {
        assert!(
            render_mode(
                &fixture.state,
                "server.test",
                "owner",
                fixture.owner.user_id,
                &ModeCommand::ChannelList(fixture.listed.clone(), list),
            )?
            .len()
                >= 2
        );
    }
    assert_eq!(
        render_topic(
            &fixture.state,
            "server.test",
            "owner",
            fixture.owner.user_id,
            &fixture.listed,
        )?
        .len(),
        2
    );
    assert_eq!(
        render_topic(
            &fixture.state,
            "server.test",
            "owner",
            fixture.owner.user_id,
            &fixture.unlisted,
        )?
        .len(),
        1
    );

    for input in [
        format!("$a:{}", account_id(40).random().to_text()),
        format!("$u:{}", fixture.member.user_id.to_base64url()),
        "$n:render*".to_owned(),
        "$c:h-*".to_owned(),
        "$q:$n:quiet*".to_owned(),
    ] {
        let mask = TypedMask::parse(&input)?;
        assert_eq!(typed_mask_text(&mask), input);
    }
    Ok(())
}

#[test]
fn mask_lists_warn_once_before_reconnectable_rules() -> Result<(), Box<dyn Error>> {
    let mut fixture = fixture()?;
    apply_command(
        &mut fixture.state,
        fixture.owner,
        CanonicalCommand::mode(
            fixture.listed.clone(),
            vec![ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse("$n:another*")?,
            }],
        )?,
        Some(ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_021_000)),
            entry_ids: vec![EntryId::from_bytes(bytes(35))],
            ..ExternalInputs::default()
        }),
    )?;
    apply_command(
        &mut fixture.state,
        fixture.owner,
        CanonicalCommand::mode(
            fixture.unlisted.clone(),
            vec![ModeChange::AddMask {
                list: MaskList::Ban,
                mask: TypedMask::parse(&format!("$a:{}", account_id(50).random().to_text()))?,
            }],
        )?,
        Some(ExternalInputs {
            utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_022_000)),
            entry_ids: vec![EntryId::from_bytes(bytes(36))],
            ..ExternalInputs::default()
        }),
    )?;

    let listed = visible_channel(&fixture.state, fixture.owner.user_id, &fixture.listed)?;
    let rendered = render_mask_list("server.test", "owner", listed, MaskList::Ban)?
        .into_iter()
        .map(encoded)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        rendered.first().map(String::as_str),
        Some(
            ":server.test NOTICE owner :Nickname and cloak masks are weak, reconnectable rules\r\n"
        )
    );
    assert_eq!(
        rendered
            .iter()
            .filter(|line| line.contains(" NOTICE "))
            .count(),
        1
    );
    let entry = rendered.get(1).ok_or("no entry")?;
    let setter_and_time = " server.test 1720000020\r\n";
    assert!(
        entry.starts_with(":server.test 367 owner ") && entry.ends_with(setter_and_time),
        "{entry}"
    );
    assert!(
        rendered
            .last()
            .is_some_and(|line| line.contains(" 368 owner "))
    );

    let user_only = render_mask_list("server.test", "owner", listed, MaskList::Exception)?
        .into_iter()
        .map(encoded)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(user_only.iter().all(|line| !line.contains(" NOTICE ")));

    let unlisted = visible_channel(&fixture.state, fixture.owner.user_id, &fixture.unlisted)?;
    let account_only = render_mask_list("server.test", "owner", unlisted, MaskList::Ban)?
        .into_iter()
        .map(encoded)
        .collect::<Result<Vec<_>, _>>()?;
    assert!(account_only.iter().all(|line| !line.contains(" NOTICE ")));
    Ok(())
}
