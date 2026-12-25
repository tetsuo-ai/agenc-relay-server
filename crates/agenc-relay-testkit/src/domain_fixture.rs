//! Accounts, sessions and commands whose identifiers are made from one byte.

use agenc_relay_domain::{
    AccountState, ApplyReceipt, AuthorizedCommand, CanonicalCommand, CommandEnvelope,
    DisplayNameValue, DomainError, DomainState, ExternalInputs, MutationPlan, NicknameValue,
    PlanDecision, SessionSeed,
};
use agenc_relay_types::{
    AccountId, AccountRandomId, ChannelInstanceId, Generation, PublicCloak, Revision, ServerId,
    SessionId, UserId, UtcSecond,
};

/// Who acts in a test.
#[derive(Clone, Copy)]
pub struct DomainTestIdentity {
    /// The connection.
    pub session_id: SessionId,
    /// The user of the connection.
    pub user_id: UserId,
    /// The account, absent for a guest.
    pub account_id: Option<AccountId>,
}

/// The identifier that repeats one byte.
#[must_use]
pub const fn bytes(seed: u8) -> [u8; 16] {
    [seed; 16]
}

/// The account of `seed`.
#[must_use]
pub const fn account_id(seed: u8) -> AccountId {
    AccountId::from_random(AccountRandomId::from_bytes(bytes(seed)))
}

/// The channel of `seed`.
#[must_use]
pub const fn channel_id(seed: u8) -> ChannelInstanceId {
    ChannelInstanceId::from_bytes(bytes(seed))
}

/// Makes a revision.
pub fn revision(value: u64) -> Result<Revision, DomainError> {
    Revision::new(value).map_err(Into::into)
}

/// Makes a generation.
pub fn generation(value: u64) -> Result<Generation, DomainError> {
    Generation::new(value).map_err(Into::into)
}

/// Applies a plan and checks the whole state after it.
pub fn apply_plan(
    state: &mut DomainState,
    plan: MutationPlan,
) -> Result<ApplyReceipt, DomainError> {
    let receipt = state.apply(plan)?;
    state.validate()?;
    Ok(receipt)
}

/// Creates the account of `seed`.
pub fn create_account(
    state: &mut DomainState,
    seed: u8,
    session_generation: u64,
) -> Result<(AccountId, Generation), DomainError> {
    let account_id = account_id(seed);
    let session_generation = generation(session_generation)?;
    let root = [seed; 32];
    let account = AccountState::new(account_id, root, session_generation, state.revision());
    let plan = state.plan_account_created(account)?;
    apply_plan(state, plan)?;
    Ok((account_id, session_generation))
}

/// Opens the session of `seed` for a guest, or for an account at a session generation.
pub fn open_session(
    state: &mut DomainState,
    seed: u8,
    nickname: &str,
    account: Option<(AccountId, Generation)>,
) -> Result<DomainTestIdentity, DomainError> {
    let account_session_generation = match account {
        Some((_, generation)) => generation,
        None => generation(0)?,
    };
    let identity = DomainTestIdentity {
        session_id: SessionId::from_bytes(bytes(seed)),
        user_id: UserId::from_bytes(bytes(seed.wrapping_add(64))),
        account_id: account.map(|(account_id, _)| account_id),
    };
    let plan = state.plan_session_opened(SessionSeed {
        session_id: identity.session_id,
        user_id: identity.user_id,
        home_server_id: ServerId::from_bytes(bytes(240)),
        account_id: identity.account_id,
        device: None,
        account_session_generation,
        nickname: NicknameValue::parse(nickname)?,
        display_name: DisplayNameValue::prepare(nickname)?,
        public_cloak: deterministic_cloak(seed)?,
        created_at_utc: UtcSecond::from_unix_seconds(1_700_000_000 + u64::from(seed)),
        revision: state.revision(),
    })?;
    apply_plan(state, plan)?;
    Ok(identity)
}

/// Authorizes a command at the current revision.
pub fn authorize(
    state: &DomainState,
    identity: DomainTestIdentity,
    command: CanonicalCommand,
) -> Result<AuthorizedCommand, DomainError> {
    let envelope = CommandEnvelope::new(
        identity.session_id,
        identity.user_id,
        state.revision(),
        command,
    );
    state.authorize(envelope).map_err(|failure| failure.error())
}

/// Authorizes and plans a command.
pub fn plan(
    state: &DomainState,
    identity: DomainTestIdentity,
    command: CanonicalCommand,
    external: Option<ExternalInputs>,
) -> Result<PlanDecision, DomainError> {
    let authorized = authorize(state, identity, command)?;
    state.plan_authorized(authorized, external)
}

/// Authorizes, plans and applies a command that changes the state.
pub fn apply_command(
    state: &mut DomainState,
    identity: DomainTestIdentity,
    command: CanonicalCommand,
    external: Option<ExternalInputs>,
) -> Result<ApplyReceipt, DomainError> {
    let PlanDecision::Mutation(plan) = plan(state, identity, command, external)? else {
        return Err(DomainError::BadState);
    };
    apply_plan(state, plan)
}

/// The public cloak of the session of `seed`; no two seeds share one.
pub fn deterministic_cloak(seed: u8) -> Result<PublicCloak, DomainError> {
    let user = format!("aaaaaaaa{}", two_base32_digits(seed));
    let host = format!(
        "bbbbbbbbbbbbbb{}",
        two_base32_digits(seed.rotate_left(3) ^ 0xa5)
    );
    PublicCloak::parse(&user, &host).map_err(Into::into)
}

fn two_base32_digits(value: u8) -> String {
    [value / 32, value % 32]
        .map(|digit| match digit {
            0..26 => char::from(b'a' + digit),
            _ => char::from(b'2' + (digit - 26)),
        })
        .into_iter()
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn no_two_sessions_share_a_cloak() {
        let cloaks: BTreeSet<_> = (0..=u8::MAX)
            .map(|seed| deterministic_cloak(seed).unwrap())
            .collect();
        assert_eq!(cloaks.len(), 256);
    }
}
