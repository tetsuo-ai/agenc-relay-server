//! The names of the members of channels.
#![forbid(unsafe_code)]

use super::*;

fn wide_names_member(
    state: &mut DomainState,
    index: u16,
) -> Result<DomainTestIdentity, Box<dyn Error>> {
    use agenc_relay_domain::{DisplayNameValue, NicknameValue, SessionSeed};
    use agenc_relay_types::{Generation, PublicCloak, ServerId, SessionId};
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut identity_bytes = [0; 16];
    identity_bytes[..2].copy_from_slice(&index.to_be_bytes());
    let identity = DomainTestIdentity {
        session_id: SessionId::from_bytes(identity_bytes),
        user_id: UserId::from_bytes(identity_bytes),
        account_id: None,
    };
    let high = char::from(*ALPHABET.get(usize::from(index / 1_024)).ok_or("high")?);
    let middle = char::from(*ALPHABET.get(usize::from(index / 32 % 32)).ok_or("middle")?);
    let low = char::from(*ALPHABET.get(usize::from(index % 32)).ok_or("low")?);
    let nickname = format!("N{index:04}");
    let plan = state.plan_session_opened(SessionSeed {
        session_id: identity.session_id,
        user_id: identity.user_id,
        home_server_id: ServerId::from_bytes([240; 16]),
        account_id: None,
        device: None,
        account_session_generation: Generation::new(0)?,
        nickname: NicknameValue::parse(&nickname)?,
        display_name: DisplayNameValue::prepare(&nickname)?,
        public_cloak: PublicCloak::parse(
            &format!("naaaaaa{high}{middle}{low}"),
            "bbbbbbbbbbbbbbbb",
        )?,
        created_at_utc: UtcSecond::from_unix_seconds(1_720_000_000),
        revision: state.revision(),
    })?;
    agenc_relay_testkit::apply_plan(state, plan)?;
    Ok(identity)
}

#[test]
fn a_names_numeric_never_exceeds_512_members() -> Result<(), Box<dyn Error>> {
    let mut state = DomainState::new()?;
    let owner = open_session(&mut state, 0, "NamesOwner", None)?;
    let channel = ChannelNameValue::parse("#wide-names")?;
    join_new(&mut state, owner, &channel, 80)?;
    for index in 1..=512 {
        let member = wide_names_member(&mut state, index)?;
        join_existing(&mut state, member, &channel)?;
    }
    let frames = render_names(
        &state,
        "server.test",
        "NamesOwner",
        owner.user_id,
        false,
        &[channel],
    )?;
    let rows: Vec<_> = frames
        .iter()
        .filter(|frame| frame.command() == "353")
        .map(|frame| {
            frame
                .trailing()
                .map_or(0, |text| text.split_ascii_whitespace().count())
        })
        .collect();
    assert_eq!(rows, vec![512, 1]);
    assert_eq!(frames.last().map(WireMessage::command), Some("366"));
    Ok(())
}

#[test]
fn a_names_snapshot_places_every_channel_ending_after_all_membership_rows()
-> Result<(), Box<dyn Error>> {
    let fixture = fixture()?;
    let frames = render_names(
        &fixture.state,
        "server.test",
        "owner",
        fixture.owner.user_id,
        false,
        &[],
    )?;
    let first_end = frames
        .iter()
        .position(|frame| frame.command() == "366")
        .ok_or("missing ending")?;
    let membership = frames.get(..first_end).ok_or("missing membership prefix")?;
    let endings = frames.get(first_end..).ok_or("missing ending suffix")?;
    assert!(membership.iter().all(|frame| frame.command() == "353"));
    assert!(endings.iter().all(|frame| frame.command() == "366"));
    assert_eq!(endings.len(), 3);
    Ok(())
}

#[test]
fn an_empty_names_selector_lists_only_joined_channels_and_always_ends() -> Result<(), Box<dyn Error>>
{
    let fixture = fixture()?;
    let member = render_names(
        &fixture.state,
        "server.test",
        "member",
        fixture.member.user_id,
        false,
        &[],
    )?
    .into_iter()
    .map(encoded)
    .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(member.len(), 2);
    assert!(member.iter().all(|line| line.contains("#render-listed")));
    let outsider = render_names(
        &fixture.state,
        "server.test",
        "outsider",
        fixture.outsider.user_id,
        false,
        &[],
    )?
    .into_iter()
    .map(encoded)
    .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        outsider,
        vec![":server.test 366 outsider * :End of NAMES list\r\n"]
    );
    Ok(())
}
