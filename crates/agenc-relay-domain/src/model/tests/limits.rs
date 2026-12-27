//! The limits that an operator sets.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn an_operator_sets_each_limit_from_one_up_to_the_highest() {
    let limits: [fn(&mut OperationalLimitValues) -> &mut usize; 8] = [
        |limits| &mut limits.sessions_per_account,
        |limits| &mut limits.channels_per_session,
        |limits| &mut limits.members_per_channel,
        |limits| &mut limits.channels,
        |limits| &mut limits.invites_per_channel,
        |limits| &mut limits.invites_per_principal,
        |limits| &mut limits.invites_global,
        |limits| &mut limits.contacts_per_account,
    ];
    for limit in limits {
        let mut values = OperationalLimits::HARD_MAX.values();
        let highest = *limit(&mut values);
        for (value, is_allowed) in [(0, false), (1, true), (highest, true), (highest + 1, false)] {
            *limit(&mut values) = value;
            assert_eq!(OperationalLimits::new(values).is_ok(), is_allowed);
        }
    }
}

#[test]
fn the_highest_limits_count_until_an_operator_sets_others() -> Result<(), DomainError> {
    let mut state = DomainState::new();
    assert_eq!(state.operational_limits(), OperationalLimits::HARD_MAX);
    let mut values = OperationalLimits::HARD_MAX.values();
    values.channels = MAX_CHANNELS - 1;
    let limits = OperationalLimits::new(values)?;
    state.set_operational_limits(limits);
    assert_eq!(state.operational_limits(), limits);
    Ok(())
}
