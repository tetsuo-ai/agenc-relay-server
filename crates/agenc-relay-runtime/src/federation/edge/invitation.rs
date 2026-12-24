//! Match the sender's original INVITE with its refusal or with the
//! correlated invitation event for its physical channel.
use super::*;
use agenc_relay_client_wire::CapabilityState;
use agenc_relay_domain::NicknameValue;
use agenc_relay_types::ChannelInstanceId;

#[cfg(test)]
#[path = "tests/invitation.rs"]
mod tests;

pub(crate) struct InviteRequester {
    channel: ChannelInstanceId,
    pub(super) origin: ReplyRequester,
}

impl InviteRequester {
    pub(super) fn new(
        channel: ChannelInstanceId,
        nick: &str,
        caps: &CapabilityState,
    ) -> Result<Self, DomainError> {
        Ok(Self {
            channel,
            origin: ReplyRequester::new(nick, caps, 0)?,
        })
    }

    pub(in crate::federation::edge) fn matches(
        &self,
        channel: ChannelInstanceId,
        request: &ParsedMessage,
        target: &NicknameValue,
    ) -> bool {
        self.channel == channel
            && request
                .middle()
                .first()
                .is_some_and(|original| original.eq_ignore_ascii_case(target.presentation()))
    }
}
