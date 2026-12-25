//! Channels with more members than anybody wants to connect.
#![forbid(unsafe_code)]

use agenc_relay_domain::{
    CanonicalCommand, ChannelNameValue, ChannelTarget, DisplayNameValue, NicknameValue,
    PlanDecision, SessionSeed,
};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::{Generation, PublicCloak, ServerId, SessionId, UserId, UtcSecond};

use super::{TestResult, apply_live_plan, plan_live};
use crate::state_core::StateCoreContext;

/// Creates the channels, each with the same `members`.
pub(crate) fn seed_channels(
    context: &mut StateCoreContext,
    names: &[&str],
    members: u16,
) -> TestResult {
    let channels = names
        .iter()
        .map(|name| ChannelNameValue::parse(name))
        .collect::<Result<Vec<_>, _>>()?;
    for index in 1..=members {
        seed_member(context, index, &channels)?;
    }
    Ok(())
}

/// Brings a user without a connection into the channels. Its nickname is `n` and seven digits.
pub(crate) fn seed_member(
    context: &mut StateCoreContext,
    index: u16,
    channels: &[ChannelNameValue],
) -> TestResult {
    let mut identity_bytes = [0; 16];
    identity_bytes[..2].copy_from_slice(&index.to_be_bytes());
    identity_bytes[15] = 0xa5;
    let identity = DomainTestIdentity {
        session_id: SessionId::from_bytes(identity_bytes),
        user_id: UserId::from_bytes(identity_bytes),
        account_id: None,
    };
    let nickname = format!("n{index:07}");
    let plan = context.domain().plan_session_opened(SessionSeed {
        session_id: identity.session_id,
        user_id: identity.user_id,
        home_server_id: ServerId::from_bytes([240; 16]),
        account_id: None,
        device: None,
        account_session_generation: Generation::new(0)?,
        nickname: NicknameValue::parse(&nickname)?,
        display_name: DisplayNameValue::prepare(&nickname)?,
        public_cloak: cloak(index)?,
        created_at_utc: UtcSecond::from_unix_seconds(1_720_000_000),
        revision: context.domain().revision(),
    })?;
    apply_live_plan(context, plan)?;
    for channel in channels {
        let join = plan_live(context, identity, &|| {
            CanonicalCommand::join(vec![ChannelTarget::new(channel.clone(), false)])
        })?;
        let PlanDecision::Mutation(plan) = join else {
            return Err("a JOIN that changes nothing".into());
        };
        apply_live_plan(context, plan)?;
    }
    Ok(())
}

fn cloak(index: u16) -> TestResult<PublicCloak> {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let letter = |value: u16| {
        let letter = ALPHABET.get(usize::from(value % 32));
        letter.copied().map(char::from).ok_or("cloak letter")
    };
    let user = format!(
        "paaaaaa{}{}{}",
        letter(index / 1_024)?,
        letter(index / 32)?,
        letter(index)?
    );
    Ok(PublicCloak::parse(&user, "qqqqqqqqqqqqqqqq")?)
}
