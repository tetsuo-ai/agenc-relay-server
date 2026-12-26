//! One line has to repeat a `CAP REQ`, so there is a longest one.

#![forbid(unsafe_code)]

use std::error::Error;

use agenc_relay_client_wire::{
    CapError, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState,
    MAX_NICKNAME_BYTES, MAX_SERVER_NAME_BYTES, MAX_TRADITIONAL_LINE_BYTES, WireMessage,
};
use agenc_relay_types::CAPABILITIES;

/// As docs/client-protocol.md says.
const LONGEST_REQUEST_BYTES: usize = 338;

// Every capability, and two of them a second time.
const LONGEST_REQUEST: &str = "account-notify account-tag away-notify batch cap-notify echo-message \
extended-join invite-notify labeled-response message-ids message-tags multi-prefix sasl \
server-time setname standard-replies userhost-in-names utf8only agenc.ag/privacy \
agenc.ag/account-controls agenc.ag/channel-controls agenc.ag/e2ee sts draft/chathistory \
sts utf8only";

#[test]
fn a_list_with_the_longest_names_has_512_bytes() -> Result<(), Box<dyn Error>> {
    assert_eq!(LONGEST_REQUEST.len(), LONGEST_REQUEST_BYTES);
    let label = "a".repeat(63);
    let server = format!("{label}.{label}");
    assert_eq!(server.len(), MAX_SERVER_NAME_BYTES);
    let nickname = "n".repeat(MAX_NICKNAME_BYTES);
    let list = WireMessage::new(&server, "CAP", &[&nickname, "LIST"], Some(LONGEST_REQUEST))?;
    assert_eq!(list.measure()?.bytes(), MAX_TRADITIONAL_LINE_BYTES);
    Ok(())
}

#[test]
fn a_request_of_338_bytes_is_repeated_and_a_longer_one_is_refused() -> Result<(), Box<dyn Error>> {
    let offer = offer()?;
    let tokens = |request: &str| request.split(' ').map(str::to_owned).collect();
    let mut client = CapabilityState::default();
    let reply = client.request(LONGEST_REQUEST, &offer);
    assert_eq!(reply, CapRequestReply::Ack(tokens(LONGEST_REQUEST)));
    assert_eq!(client.enabled_names(), CAPABILITIES);

    let with_unknown = LONGEST_REQUEST.replace("sts utf8only", "no-such-name");
    assert_eq!(with_unknown.len(), LONGEST_REQUEST_BYTES);
    let one_more = LONGEST_REQUEST.replace("sts utf8only", "sts -utf8only");
    assert_eq!(one_more.len(), LONGEST_REQUEST_BYTES + 1);
    for request in [with_unknown, one_more] {
        let mut client = CapabilityState::default();
        let reply = client.request(&request, &offer);
        let beginning = request.get(..LONGEST_REQUEST_BYTES).ok_or("no beginning")?;
        assert_eq!(reply, CapRequestReply::Nak(tokens(beginning)));
        assert!(client.enabled_names().is_empty());
    }
    Ok(())
}

#[test]
fn a_nak_repeats_the_beginning_of_a_long_request() -> Result<(), Box<dyn Error>> {
    let offer = offer()?;
    let one_name = "x".repeat(501);
    let many_names = "batch ".repeat(80);
    let wide_characters = "\u{20ac}".repeat(150);
    for request in [&one_name, &many_names, &wide_characters] {
        let CapRequestReply::Nak(repeated) = CapabilityState::default().request(request, &offer)
        else {
            return Err("a list longer than its reply is accepted".into());
        };
        let repeated = repeated.join(" ");
        assert!(request.starts_with(&repeated));
        let cut = LONGEST_REQUEST_BYTES - repeated.len();
        assert!(cut < "\u{20ac}".len(), "{cut} bytes less than possible");
    }
    Ok(())
}

/// An offer of every capability.
fn offer() -> Result<CapabilityProfile, CapError> {
    let capabilities = CAPABILITIES.iter().map(|name| {
        let value = match *name {
            "sasl" => Some("AGENC-PASSWORD"),
            "sts" => Some("duration=31536000"),
            "agenc.ag/privacy" | "agenc.ag/account-controls" | "agenc.ag/channel-controls" => {
                Some("v1")
            }
            "agenc.ag/e2ee" => Some("1"),
            _ => None,
        };
        CapabilitySpec::new(name, value)
    });
    CapabilityProfile::new(capabilities.collect::<Result<_, _>>()?)
}
