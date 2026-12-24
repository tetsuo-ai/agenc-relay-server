//! What an edge shows its client of the replies of the coordinator.

use crate::RuntimeError;
use agenc_relay_client_wire::{CapabilityState, ParsedMessage, WireMessage};

pub(super) fn private_account_frames(
    capabilities: &CapabilityState,
    prefix: &str,
    nickname: &str,
    request: &ParsedMessage,
    frames: Vec<WireMessage>,
) -> Result<Vec<WireMessage>, RuntimeError> {
    if request.command() != "ACCT" || capabilities.enabled("standard-replies") {
        return Ok(frames);
    }
    let mut filtered = Vec::new();
    for frame in frames {
        match frame.command() {
            "NOTE" => {}
            "FAIL" => filtered.push(crate::client_render::failure_frame(
                capabilities,
                prefix,
                nickname,
                request,
                agenc_relay_domain::DomainError::BadState,
                None,
            )?),
            _ => filtered.push(frame),
        }
    }
    Ok(filtered)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::negotiated_capabilities;
    use agenc_relay_client_wire::{FramedLine, RenderError, parse_message};

    #[test]
    fn account_notes_and_failures_follow_the_current_standard_reply_capability()
    -> Result<(), Box<dyn core::error::Error>> {
        let request = parse_message(FramedLine::new("ACCT DELETE")?)?.ok_or("empty request")?;
        let fallback = private_account_frames(
            &CapabilityState::default(),
            "edge.test",
            "sam",
            &request,
            account_frames()?,
        )?;
        assert_eq!(fallback.len(), 1);
        assert_eq!(fallback.first().ok_or("missing fallback")?.command(), "481");
        let capabilities = negotiated_capabilities(&["standard-replies"])?;
        assert_eq!(
            private_account_frames(
                &capabilities,
                "edge.test",
                "sam",
                &request,
                account_frames()?,
            )?,
            account_frames()?
        );
        Ok(())
    }

    fn account_frames() -> Result<Vec<WireMessage>, RenderError> {
        Ok(vec![
            WireMessage::new(
                "edge.test",
                "NOTE",
                &["ACCT", "UPDATED"],
                Some("Account setting updated"),
            )?,
            WireMessage::new(
                "edge.test",
                "FAIL",
                &["ACCT", "BAD_STATE"],
                Some("Command is not valid in the current state"),
            )?,
        ])
    }
}
