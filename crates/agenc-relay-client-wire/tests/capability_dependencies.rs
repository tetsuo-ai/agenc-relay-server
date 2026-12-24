#![forbid(unsafe_code)]

//! Capability dependencies.

use std::error::Error;

use agenc_relay_client_wire::{
    CapError, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState,
};

const PARSER_BACKED_CAPABILITIES: &[&str] = &["account-tag", "server-time", "message-ids", "batch"];

#[test]
fn parser_backed_capabilities_negotiate_independently() -> Result<(), Box<dyn Error>> {
    for capability in PARSER_BACKED_CAPABILITIES {
        let advertised = profile(&[capability])?;
        let mut state = CapabilityState::default();
        assert!(matches!(
            state.request(capability, &advertised)?,
            CapRequestReply::Ack(_)
        ));
        assert_eq!(state.list()?, [capability.to_string()]);
    }
    Ok(())
}

#[test]
fn composed_capabilities_require_their_dependencies() -> Result<(), Box<dyn Error>> {
    assert_invalid(&["message-tags", "labeled-response"])?;
    profile(&["message-tags", "batch", "labeled-response"])?;

    assert_invalid(&[
        "message-tags",
        "server-time",
        "message-ids",
        "draft/chathistory",
    ])?;
    assert_invalid(&["message-tags", "batch", "message-ids", "draft/chathistory"])?;
    assert_invalid(&["message-tags", "batch", "server-time", "draft/chathistory"])?;
    profile(&[
        "message-tags",
        "batch",
        "server-time",
        "message-ids",
        "draft/chathistory",
    ])?;
    Ok(())
}

#[test]
fn extended_join_is_enabled_without_account_notify() -> Result<(), Box<dyn Error>> {
    let advertised = profile(&["account-notify", "extended-join"])?;
    let mut state = CapabilityState::default();
    assert!(matches!(
        state.request("extended-join", &advertised)?,
        CapRequestReply::Ack(_)
    ));
    assert_eq!(state.list()?, ["extended-join"]);
    assert!(matches!(
        state.request("account-notify", &advertised)?,
        CapRequestReply::Ack(_)
    ));
    assert!(matches!(
        state.request("-account-notify", &advertised)?,
        CapRequestReply::Ack(_)
    ));
    assert_eq!(state.list()?, ["extended-join"]);
    Ok(())
}

#[test]
fn standalone_capabilities_have_no_graph_dependencies() -> Result<(), Box<dyn Error>> {
    for capability in [
        "account-notify",
        "away-notify",
        "cap-notify",
        "echo-message",
        "extended-join",
        "invite-notify",
        "message-tags",
        "monitor",
        "multi-prefix",
        "sasl",
        "setname",
        "standard-replies",
        "userhost-in-names",
        "utf8only",
        "agenc.ag/privacy",
        "agenc.ag/account-controls",
        "agenc.ag/account-credentials",
        "agenc.ag/channel-controls",
        "agenc.ag/recovery",
        "sts",
        "agenc.ag/account-create",
    ] {
        profile(&[capability])?;
    }
    Ok(())
}

fn assert_invalid(names: &[&str]) -> Result<(), Box<dyn Error>> {
    assert_eq!(profile(names).err(), Some(CapError::InvalidAdvertisement));
    Ok(())
}

fn profile(names: &[&str]) -> Result<CapabilityProfile, CapError> {
    let mut capabilities = Vec::new();
    capabilities
        .try_reserve_exact(names.len())
        .map_err(|_| CapError::AllocationFailed)?;
    for name in names {
        capabilities.push(spec(name)?);
    }
    CapabilityProfile::new(capabilities)
}

fn spec(name: &str) -> Result<CapabilitySpec, CapError> {
    let value = match name {
        "agenc.ag/privacy"
        | "agenc.ag/account-controls"
        | "agenc.ag/account-credentials"
        | "agenc.ag/channel-controls"
        | "agenc.ag/account-create" => Some("v1"),
        "agenc.ag/recovery" => Some("v1.AAAAAAAAAAAAAAAAAAAAAA"),
        "sasl" => Some("AGENC-OPAQUE"),
        "sts" => Some("duration=31536000"),
        _ => None,
    };
    CapabilitySpec::new(name, value)
}
