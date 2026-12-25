//! What clients see of other people: their masks, and whether they are away.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn userhost_uses_public_cloaks_away_flags_and_presence_privacy() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let targets = [
        "RenderOwner",
        "RenderMember",
        "RenderOutsider",
        "MissingRenderUser",
    ]
    .into_iter()
    .map(agenc_relay_domain::NicknameValue::parse)
    .collect::<Result<Vec<_>, _>>()?;
    let replies = render_user_query(
        &fixture.state,
        viewer("owner", fixture.owner.user_id),
        &UserQuery::Userhost(targets),
    )?
    .into_iter()
    .map(encoded)
    .collect::<Result<Vec<_>, _>>()?;
    let owner = fixture
        .state
        .session(fixture.owner.user_id)
        .ok_or("owner")?;
    let member = fixture
        .state
        .session(fixture.member.user_id)
        .ok_or("member")?;
    // The mask frames the components: u-<user>@h-<host>.invalid.
    assert_eq!(
        replies,
        vec![format!(
            ":server.test 302 owner :RenderOwner=+u-{}@h-{}.invalid \
             RenderMember=-u-{}@h-{}.invalid\r\n",
            std::str::from_utf8(owner.public_cloak().user_component())?,
            std::str::from_utf8(owner.public_cloak().host_component())?,
            std::str::from_utf8(member.public_cloak().user_component())?,
            std::str::from_utf8(member.public_cloak().host_component())?,
        )]
    );
    let hidden = render_user_query(
        &fixture.state,
        viewer("outsider", fixture.outsider.user_id),
        &UserQuery::Userhost(vec![agenc_relay_domain::NicknameValue::parse(
            "RenderMember",
        )?]),
    )?
    .into_iter()
    .map(encoded)
    .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(hidden, vec![":server.test 302 outsider :\r\n"]);
    Ok(())
}

/// `userhost-in-names` tokens and the user and host fields of
/// WHO and WHOIS spell the public cloak in its user-mask framing,
/// and no reply carries the bare components. The expected text is built
/// from the stored components, not the formatter.
#[test]
fn names_who_and_whois_render_the_framed_public_cloak() -> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let cloak_of = |user_id| -> Result<(String, String), Box<dyn Error>> {
        let cloak = fixture
            .state
            .session(user_id)
            .ok_or("session")?
            .public_cloak();
        Ok((
            std::str::from_utf8(cloak.user_component())?.to_owned(),
            std::str::from_utf8(cloak.host_component())?.to_owned(),
        ))
    };
    let (owner_user, owner_host) = cloak_of(fixture.owner.user_id)?;
    let (member_user, member_host) = cloak_of(fixture.member.user_id)?;

    let names = render_names(
        &fixture.state,
        "server.test",
        "owner",
        fixture.owner.user_id,
        true,
        std::slice::from_ref(&fixture.listed),
    )?;
    let mut tokens: Vec<_> = names
        .iter()
        .filter(|frame| frame.command() == "353")
        .filter_map(WireMessage::trailing)
        .flat_map(|text| text.split(' '))
        .collect();
    tokens.sort_unstable();
    assert_eq!(
        tokens,
        [
            format!("&RenderMember!u-{member_user}@h-{member_host}.invalid"),
            format!("~RenderOwner!u-{owner_user}@h-{owner_host}.invalid"),
        ]
    );

    let who = render_user_query(
        &fixture.state,
        viewer("owner", fixture.owner.user_id),
        &UserQuery::Who(Some(WhoTarget::Channel(fixture.listed.clone()))),
    )?;
    let mut rows: Vec<Vec<String>> = who
        .iter()
        .filter(|frame| frame.command() == "352")
        .map(|frame| frame.middle().to_vec())
        .collect();
    rows.sort_unstable();
    let row = |nickname: &str, user: &str, host: &str, flags: &str| {
        [
            "owner".to_owned(),
            "#render-listed".to_owned(),
            format!("u-{user}"),
            format!("h-{host}.invalid"),
            "server.test".to_owned(),
            nickname.to_owned(),
            flags.to_owned(),
        ]
    };
    let mut expected = vec![
        row("RenderOwner", &owner_user, &owner_host, "H~"),
        row("RenderMember", &member_user, &member_host, "G&"),
    ];
    expected.sort_unstable();
    assert_eq!(rows, expected);

    let whois = render_user_query(
        &fixture.state,
        viewer("owner", fixture.owner.user_id),
        &UserQuery::Whois(agenc_relay_domain::NicknameValue::parse("RenderMember")?),
    )?;
    let first = whois.first().ok_or("WHOIS 311")?;
    assert_eq!(first.command(), "311");
    assert_eq!(
        first.middle(),
        [
            "owner".to_owned(),
            "RenderMember".to_owned(),
            format!("u-{member_user}"),
            format!("h-{member_host}.invalid"),
            "*".to_owned(),
        ]
    );
    let relay = whois.get(1).ok_or("WHOIS 312")?;
    assert_eq!(
        (relay.command(), relay.trailing()),
        ("312", Some("AgenC Relay server"))
    );

    for frame in names.into_iter().chain(who).chain(whois) {
        let line = encoded(frame)?;
        for (user, host) in [(&owner_user, &owner_host), (&member_user, &member_host)] {
            assert!(!line.contains(&format!("!{user}@{host}")), "{line}");
            assert!(!line.contains(&format!(" {user} {host} ")), "{line}");
        }
    }
    Ok(())
}

/// The host field of a WHO row is the visible text a `$c:` cloak
/// mask matches, so a ban on the host a user's own
/// WHO row shows keeps that user out of a channel. A ban on the bare host
/// component, the text WHO showed before the framing, matches no one.
/// Each ban is on its own channel; the bare component comes from the
/// stored cloak, not from the reply.
#[test]
fn a_cloak_ban_on_the_who_host_field_matches_the_user_it_names() -> Result<(), Box<dyn Error>> {
    let mut fixture = fixture()?;
    let who = render_user_query(
        &fixture.state,
        viewer("RenderOutsider", fixture.outsider.user_id),
        &UserQuery::Who(None),
    )?;
    let row = who
        .iter()
        .find(|frame| frame.command() == "352")
        .ok_or("outsider WHO row")?;
    let who_host = row.middle().get(3).ok_or("WHO host field")?.clone();
    let bare_host = std::str::from_utf8(
        fixture
            .state
            .session(fixture.outsider.user_id)
            .ok_or("outsider session")?
            .public_cloak()
            .host_component(),
    )?
    .to_owned();

    for (seed, name, host, banned) in [
        (23, "#render-cloak-bare", bare_host, false),
        (24, "#render-cloak-who", who_host, true),
    ] {
        let channel = ChannelNameValue::parse(name)?;
        join_new(&mut fixture.state, fixture.owner, &channel, seed)?;
        apply_command(
            &mut fixture.state,
            fixture.owner,
            CanonicalCommand::mode(
                channel.clone(),
                vec![ModeChange::AddMask {
                    list: MaskList::Ban,
                    mask: TypedMask::parse(&format!("$c:{host}"))?,
                }],
            )?,
            Some(ExternalInputs {
                utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_030_000)),
                entry_ids: vec![EntryId::from_bytes(bytes(seed))],
                ..ExternalInputs::default()
            }),
        )?;
        let decision = agenc_relay_testkit::plan(
            &fixture.state,
            fixture.outsider,
            CanonicalCommand::join(vec![ChannelTarget::new(channel, false)])?,
            Some(ExternalInputs {
                utc_now: Some(UtcMillisecond::from_unix_milliseconds(1_720_000_031_000)),
                monotonic_now: Some(MonotonicTick::from_ticks(1)),
                ..ExternalInputs::default()
            }),
        )?;
        match decision {
            agenc_relay_domain::PlanDecision::Rejected(rejected) if banned => {
                let failure = rejected.failures().first().ok_or("JOIN failure")?;
                assert_eq!(failure.error(), agenc_relay_domain::DomainError::Banned);
            }
            agenc_relay_domain::PlanDecision::Mutation(_) if !banned => {}
            _ => return Err(format!("a ban on $c:{host} decided {name} wrongly").into()),
        }
    }
    Ok(())
}
