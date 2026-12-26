//! What `LIST` shows, and what it costs.
#![forbid(unsafe_code)]

use super::*;

/// Adds channels after those that are there already, and returns their names.
fn add_channels(
    state: &mut DomainState,
    count: u32,
    visibility: Visibility,
) -> Result<Vec<ChannelName>, DomainError> {
    let mut names = Vec::new();
    for _ in 0..count {
        let number = state.channels.len();
        let id = u128::try_from(number).map_err(|_| DomainError::Overflow)?;
        let id = ChannelInstanceId::from_bytes(id.to_be_bytes());
        let name = ChannelName::parse(&format!("#list-{number}"))?;
        let owner = UserId::from_bytes(bytes(1));
        let mut channel = crate::ChannelState::new_ephemeral(
            id,
            name.clone(),
            Principal::Guest(owner),
            Membership::new(owner, None, Role::Owner),
            UtcSecond::from_unix_seconds(10),
            Revision::new(1),
        );
        channel.visibility = visibility;
        state.channel_names.insert(name.clone(), id);
        state.insert_channel(channel);
        names.push(name);
    }
    Ok(names)
}

fn shown(state: &DomainState, names: &[ChannelName]) -> Vec<ChannelName> {
    let rows = state.select_channel_list(names).into_iter();
    rows.map(|row| row.name().clone()).collect()
}

fn tokens(state: &DomainState, names: Vec<ChannelName>) -> Result<u64, DomainError> {
    let user = UserId::from_bytes(bytes(1));
    let charges = state.command_charges(user, &CanonicalCommand::list(names)?);
    let queries = charges
        .iter()
        .filter(|charge| charge.bucket() == RateBucket::ExpensiveQuery(user));
    Ok(queries.map(|charge| charge.tokens()).sum())
}

#[test]
fn a_list_without_names_shows_the_first_200_channels_that_are_not_hidden() -> Result<(), DomainError>
{
    let mut state = DomainState::new();
    add_channels(&mut state, 200, Visibility::Secret)?;
    let listed = add_channels(&mut state, 200, Visibility::Listed)?;
    assert!(shown(&state, &[]) == listed);

    let one_more = add_channels(&mut state, 1, Visibility::Listed)?;
    assert!(shown(&state, &[]) == listed);
    assert!(shown(&state, &one_more) == one_more);
    Ok(())
}

#[test]
fn a_list_leaves_a_hidden_channel_out_like_one_that_does_not_exist() -> Result<(), DomainError> {
    let mut state = DomainState::new();
    let listed = add_channels(&mut state, 1, Visibility::Listed)?;
    let mut names = listed.clone();
    names.extend(add_channels(&mut state, 1, Visibility::Unlisted)?);
    names.extend(add_channels(&mut state, 1, Visibility::Secret)?);
    names.push(ChannelName::parse("#absent")?);
    assert!(shown(&state, &names) == listed);
    Ok(())
}

#[test]
fn a_list_costs_a_token_for_every_20_channels_that_are_not_hidden() -> Result<(), DomainError> {
    for (count, expected) in [
        (0, 1),
        (1, 1),
        (20, 1),
        (21, 2),
        (40, 2),
        (41, 3),
        (200, 10),
        (201, 10),
    ] {
        let mut state = DomainState::new();
        add_channels(&mut state, 100, Visibility::Unlisted)?;
        add_channels(&mut state, count, Visibility::Listed)?;
        assert_eq!(tokens(&state, Vec::new())?, expected, "{count} channels");
    }
    let mut state = DomainState::new();
    let names = add_channels(&mut state, 20, Visibility::Listed)?;
    assert_eq!(tokens(&state, names)?, 1);
    Ok(())
}
