#![forbid(unsafe_code)]

use super::*;
use crate::test_support::TestResult;
use agenc_relay_client_wire::{FramedLine, parse_message};

fn parsed(line: &str) -> TestResult<ParsedMessage> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "missing request".into())
}

#[test]
fn original_invitation_needs_the_same_physical_channel_and_nickname() -> TestResult {
    let channel = ChannelInstanceId::from_bytes([17; 16]);
    let original = InviteRequester::new(channel, "Sam", &CapabilityState::default())?;
    let request = parsed("@label=x INVITE Guest #room")?;
    let guest = NicknameValue::parse("GUEST")?;
    assert!(original.matches(channel, &request, &guest));
    assert!(!original.matches(ChannelInstanceId::from_bytes([18; 16]), &request, &guest));
    assert!(!original.matches(channel, &request, &NicknameValue::parse("another")?));
    assert!(!original.matches(channel, &parsed("INVITE")?, &guest));
    Ok(())
}
