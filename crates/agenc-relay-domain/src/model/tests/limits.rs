//! The limits that an operator sets.
#![forbid(unsafe_code)]

use super::*;

#[test]
fn operational_limits_validate_hard_bounds_and_replace_atomically() -> Result<(), DomainError> {
    let lowered = OperationalLimits::new(OperationalLimitValues {
        sessions_per_account: 2,
        channels_per_session: 3,
        members_per_channel: 4,
        channels: 5,
        invites_per_channel: 6,
        invites_per_principal: 7,
        invites_global: 8,
        contacts_per_account: 9,
    })?;
    let mut state = DomainState::new();
    assert_eq!(state.operational_limits(), OperationalLimits::HARD_MAX);
    state.set_operational_limits(lowered);
    assert_eq!(state.operational_limits(), lowered);

    let mut invalid = lowered.values();
    invalid.sessions_per_account = 0;
    assert_eq!(
        OperationalLimits::new(invalid),
        Err(DomainError::InvalidArgument)
    );
    invalid = OperationalLimits::HARD_MAX.values();
    invalid.channels = MAX_CHANNELS.saturating_add(1);
    assert_eq!(
        OperationalLimits::new(invalid),
        Err(DomainError::InvalidArgument)
    );
    Ok(())
}
