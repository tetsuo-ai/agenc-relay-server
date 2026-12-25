//! Who is online, and what nobody may see of others.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn private_monitor_changes_preserve_the_projected_session_revision() -> Result<(), Box<dyn Error>> {
    let mut fixture = fixture()?;
    let revision = fixture
        .state
        .session(fixture.owner.user_id)
        .ok_or("owner absent")?
        .revision();
    apply_command(
        &mut fixture.state,
        fixture.owner,
        CanonicalCommand::presence(PresenceCommand::MonitorClear)?,
        None,
    )?;
    assert_eq!(
        fixture
            .state
            .session(fixture.owner.user_id)
            .ok_or("owner absent")?
            .revision(),
        revision
    );
    Ok(())
}

#[test]
fn monitor_lists_keep_offline_targets_and_status_uses_presence_numerics()
-> Result<(), Box<dyn Error>> {
    let mut fixture = fixture()?;
    apply_command(
        &mut fixture.state,
        fixture.owner,
        CanonicalCommand::presence(PresenceCommand::MonitorAdd(vec![
            agenc_relay_domain::NicknameValue::parse("RenderOutsider")?,
        ]))?,
        None,
    )?;
    let listing = render_presence_query(
        &fixture.state,
        "server.test",
        "owner",
        fixture.owner.user_id,
        &PresenceCommand::MonitorList,
    )?
    .into_iter()
    .map(encoded)
    .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        listing,
        vec![
            ":server.test 732 owner :MissingRenderUser\r\n",
            ":server.test 732 owner :RenderMember\r\n",
            ":server.test 732 owner :RenderOutsider\r\n",
            ":server.test 732 owner :RenderOwner\r\n",
            ":server.test 733 owner :End of MONITOR list\r\n",
        ]
    );
    let status = render_presence_query(
        &fixture.state,
        "server.test",
        "owner",
        fixture.owner.user_id,
        &PresenceCommand::MonitorStatus,
    )?
    .into_iter()
    .map(encoded)
    .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        status,
        vec![
            ":server.test 731 owner :MissingRenderUser\r\n",
            ":server.test 730 owner :RenderMember\r\n",
            ":server.test 731 owner :RenderOutsider\r\n",
            ":server.test 730 owner :RenderOwner\r\n",
        ]
    );
    Ok(())
}

#[test]
fn names_lists_who_and_presence_apply_privacy_before_rendering() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let all_names = render_names(
        &fixture.state,
        "server.test",
        "owner",
        fixture.owner.user_id,
        true,
        &[],
    )?;
    assert!(all_names.len() >= 6);
    let selected_names = render_names(
        &fixture.state,
        "server.test",
        "owner",
        fixture.owner.user_id,
        false,
        std::slice::from_ref(&fixture.listed),
    )?;
    assert!(selected_names.len() >= 2);
    assert_eq!(
        selected_channel_ids(
            &fixture.state,
            fixture.owner.user_id,
            &[ChannelNameValue::parse("#missing-render")?],
        )
        .err(),
        Some(RuntimeError::InvalidValue)
    );

    assert_eq!(
        render_list(&fixture.state, "server.test", "owner", &[])?.len(),
        3
    );
    assert_eq!(
        render_list(
            &fixture.state,
            "server.test",
            "owner",
            &[fixture.listed.clone(), fixture.unlisted.clone()],
        )?
        .len(),
        3
    );
    assert_eq!(
        render_list(
            &fixture.state,
            "server.test",
            "owner",
            std::slice::from_ref(&fixture.unlisted),
        )?
        .len(),
        2
    );

    let member_name = agenc_relay_domain::NicknameValue::parse("RenderMember")?;
    let missing_name = agenc_relay_domain::NicknameValue::parse("MissingRenderUser")?;
    let queries = [
        UserQuery::Who(None),
        UserQuery::Who(Some(WhoTarget::Nickname(member_name.clone()))),
        UserQuery::Who(Some(WhoTarget::Channel(fixture.listed.clone()))),
        UserQuery::Whois(member_name.clone()),
        UserQuery::Whois(missing_name.clone()),
        UserQuery::Ison(vec![
            agenc_relay_domain::NicknameValue::parse("RenderOwner")?,
            member_name.clone(),
            missing_name.clone(),
        ]),
        UserQuery::Userhost(vec![member_name.clone(), missing_name.clone()]),
    ];
    for query in &queries {
        assert!(
            !render_user_query(
                &fixture.state,
                viewer("owner", fixture.owner.user_id),
                query,
            )?
            .is_empty()
        );
    }
    for (query, count) in [
        (PresenceCommand::MonitorList, 4),
        (PresenceCommand::MonitorStatus, 3),
    ] {
        assert_eq!(
            render_presence_query(
                &fixture.state,
                "server.test",
                "owner",
                fixture.owner.user_id,
                &query,
            )?
            .len(),
            count
        );
    }
    assert_eq!(
        render_presence_query(
            &fixture.state,
            "server.test",
            "owner",
            fixture.owner.user_id,
            &PresenceCommand::MonitorClear,
        )
        .err(),
        Some(RuntimeError::InvalidValue)
    );
    let whois = |target: &str| {
        let target = agenc_relay_domain::NicknameValue::parse(target)?;
        let query = UserQuery::Whois(target);
        let asker = fixture.outsider.user_id;
        let lines = render_user_query(&fixture.state, viewer("outsider", asker), &query)?;
        Ok::<_, Box<dyn Error>>(lines.len())
    };
    assert_eq!(whois("RenderOwner")?, 2);
    assert!(whois("RenderOutsider")? >= 4);

    let listed = visible_projection(
        fixture
            .state
            .project_channel(fixture.owner.user_id, channel_id(20))?,
    )?;
    let unlisted = visible_projection(
        fixture
            .state
            .project_channel(fixture.owner.user_id, channel_id(21))?,
    )?;
    let secret = visible_projection(
        fixture
            .state
            .project_channel(fixture.owner.user_id, channel_id(22))?,
    )?;
    let mut frames = Vec::new();
    render_names_channel(
        &fixture.state,
        "server.test",
        "owner",
        true,
        &listed,
        &mut frames,
    )?;
    render_names_channel(
        &fixture.state,
        "server.test",
        "owner",
        false,
        &unlisted,
        &mut frames,
    )?;
    render_names_channel(
        &fixture.state,
        "server.test",
        "owner",
        false,
        &secret,
        &mut frames,
    )?;
    assert!(frames.len() >= 6);
    Ok(())
}
