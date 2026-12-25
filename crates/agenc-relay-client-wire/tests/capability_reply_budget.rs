//! Boundary coverage for renderable CAP ACK, NAK, and LIST payloads.

#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_wire::{
    CapError, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState,
    MAX_SERVER_NAME_BYTES, MAX_TRADITIONAL_LINE_BYTES, WireMessage,
};
use agenc_relay_types::CAPABILITIES;

const MAX_CAP_TARGET_WIRE_BYTES: usize = 32;
const CAP_LIST_FIXED_BYTES: usize = 1
    + MAX_SERVER_NAME_BYTES
    + 1
    + "CAP".len()
    + 1
    + MAX_CAP_TARGET_WIRE_BYTES
    + 1
    + "LIST".len()
    + 2;
const CAP_COMMAND_BYTES: usize = MAX_TRADITIONAL_LINE_BYTES - 2;
const CAP_TOKEN_LIST_BUDGET: usize = CAP_COMMAND_BYTES - CAP_LIST_FIXED_BYTES;
const MAX_SERVER_NAME: &str = concat!(
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
);
const MAX_CAP_TARGET: &str = "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn";

// Every capability, and two of them a second time.
const EXACT_REQUEST: &str = "account-notify account-tag away-notify batch cap-notify echo-message \
extended-join invite-notify labeled-response message-ids message-tags multi-prefix sasl \
server-time setname standard-replies userhost-in-names utf8only agenc.ag/privacy \
agenc.ag/account-controls agenc.ag/channel-controls agenc.ag/e2ee sts draft/chathistory \
sts utf8only";
const EXACT_NAK_REQUEST: &str = "account-notify account-tag away-notify batch cap-notify \
echo-message extended-join invite-notify labeled-response message-ids message-tags multi-prefix \
sasl server-time setname standard-replies userhost-in-names utf8only agenc.ag/privacy \
agenc.ag/account-controls agenc.ag/channel-controls agenc.ag/e2ee sts draft/chathistory \
no-such-name";
const PLUS_ONE_REQUEST: &str = "account-notify account-tag away-notify batch cap-notify \
echo-message extended-join invite-notify labeled-response message-ids message-tags multi-prefix \
sasl server-time setname standard-replies userhost-in-names utf8only agenc.ag/privacy \
agenc.ag/account-controls agenc.ag/channel-controls agenc.ag/e2ee sts draft/chathistory \
sts -utf8only";

#[test]
fn capability_budget_remains_traditional_inside_the_extended_envelope() -> Result<(), Box<dyn Error>>
{
    assert_eq!(MAX_SERVER_NAME.len(), MAX_SERVER_NAME_BYTES);
    assert_eq!(MAX_CAP_TARGET.len(), MAX_CAP_TARGET_WIRE_BYTES);

    let exact = WireMessage::new(
        MAX_SERVER_NAME,
        "CAP",
        &[MAX_CAP_TARGET, "LIST"],
        Some(EXACT_REQUEST),
    )?;
    assert_eq!(exact.measure()?.bytes(), MAX_TRADITIONAL_LINE_BYTES);
    let extended = WireMessage::new(
        MAX_SERVER_NAME,
        "CAP",
        &[MAX_CAP_TARGET, "LIST"],
        Some(PLUS_ONE_REQUEST),
    )?;
    assert_eq!(extended.measure()?.bytes(), MAX_TRADITIONAL_LINE_BYTES + 1);
    Ok(())
}

#[test]
fn req_accepts_exact_ack_and_refuses_plus_one_without_a_change() -> Result<(), Box<dyn Error>> {
    let profile = profile()?;
    assert_eq!(EXACT_REQUEST.len(), CAP_TOKEN_LIST_BUDGET);
    assert_eq!(PLUS_ONE_REQUEST.len(), CAP_TOKEN_LIST_BUDGET + 1);

    let mut exact = CapabilityState::default();
    assert_eq!(
        exact.request(EXACT_REQUEST, &profile)?,
        CapRequestReply::Ack(request_tokens(EXACT_REQUEST)?)
    );
    assert_eq!(exact.list()?, CAPABILITIES);

    let mut plus_one = CapabilityState::default();
    let CapRequestReply::Nak(repeated) = plus_one.request(PLUS_ONE_REQUEST, &profile)? else {
        return Err("a list longer than its reply was acknowledged".into());
    };
    let (beginning, _) = PLUS_ONE_REQUEST.split_at(CAP_TOKEN_LIST_BUDGET);
    assert_eq!(repeated.join(" "), beginning);
    assert!(plus_one.list()?.is_empty());
    assert!(plus_one.blocks_registration());
    Ok(())
}

#[test]
fn a_nak_repeats_at_least_the_first_hundred_characters() -> Result<(), Box<dyn Error>> {
    let profile = profile()?;
    let one_name = "x".repeat(501);
    let many_names = "batch ".repeat(80);
    let wide_characters = "\u{20ac}".repeat(150);
    for request in [&one_name, &many_names, &wide_characters] {
        let mut state = CapabilityState::default();
        let CapRequestReply::Nak(repeated) = state.request(request, &profile)? else {
            return Err("a list longer than its reply was acknowledged".into());
        };
        let repeated = repeated.join(" ");
        assert!(request.starts_with(&repeated));
        assert!(repeated.len() >= 100, "{} bytes", repeated.len());
        assert!(repeated.len() <= CAP_TOKEN_LIST_BUDGET);
        assert!(state.list()?.is_empty());
    }
    Ok(())
}

#[test]
fn req_returns_an_exact_boundary_nak_without_enabling_any_token() -> Result<(), Box<dyn Error>> {
    let profile = profile()?;
    assert_eq!(EXACT_NAK_REQUEST.len(), CAP_TOKEN_LIST_BUDGET);

    let mut state = CapabilityState::default();
    assert_eq!(
        state.request(EXACT_NAK_REQUEST, &profile)?,
        CapRequestReply::Nak(request_tokens(EXACT_NAK_REQUEST)?)
    );
    assert!(state.list()?.is_empty());
    Ok(())
}

/// An offer of every capability.
fn profile() -> Result<CapabilityProfile, CapError> {
    let mut capabilities = Vec::new();
    for name in CAPABILITIES {
        let value = match *name {
            "sasl" => Some("AGENC-PASSWORD"),
            "sts" => Some("duration=31536000"),
            "agenc.ag/privacy" | "agenc.ag/account-controls" | "agenc.ag/channel-controls" => {
                Some("v1")
            }
            "agenc.ag/e2ee" => Some("1"),
            _ => None,
        };
        capabilities.push(CapabilitySpec::new(name, value)?);
    }
    CapabilityProfile::new(capabilities)
}

fn request_tokens(request: &str) -> Result<Vec<String>, CapError> {
    let token_count = request.split_ascii_whitespace().count();
    let mut tokens = Vec::new();
    tokens
        .try_reserve_exact(token_count)
        .map_err(|_| CapError::AllocationFailed)?;
    for token in request.split_ascii_whitespace() {
        let mut owned = String::new();
        owned
            .try_reserve_exact(token.len())
            .map_err(|_| CapError::AllocationFailed)?;
        owned.push_str(token);
        tokens.push(owned);
    }
    Ok(tokens)
}
