#![forbid(unsafe_code)]

//! Renderer parameter, tag and line rules reached one at a time.

use std::error::Error;

use agenc_relay_client_wire::{
    MAX_COMMAND_BYTES, MAX_PARAMETERS, MAX_SERVER_TAG_DATA_BYTES, RenderError, WireMessage,
    isupport_messages,
};

type TestResult = Result<(), Box<dyn Error>>;

#[test]
fn parameters_are_counted_and_shaped() {
    let many: Vec<&str> = vec!["p"; MAX_PARAMETERS + 1];
    assert_eq!(
        WireMessage::new("s", "NOTICE", &many, None).err(),
        Some(RenderError::InvalidSyntax)
    );
    for middle in [[""], [":x"], ["a b"]] {
        assert_eq!(
            WireMessage::new("s", "NOTICE", &middle, None).err(),
            Some(RenderError::InvalidSyntax),
            "{middle:?}"
        );
    }
    assert_eq!(
        WireMessage::new("s", "NOTICE", &["t"], Some("a\nb")).err(),
        Some(RenderError::InvalidSyntax)
    );
}

#[test]
fn oversized_tag_keys_and_values_exceed_the_line_budget() -> TestResult {
    let mut message = WireMessage::new("s", "NOTICE", &["t"], Some("x"))?;
    let long = "k".repeat(5_000);
    assert_eq!(
        message.add_server_tag(&long, None).err(),
        Some(RenderError::LineBudget)
    );
    assert_eq!(
        message.add_server_tag("time", Some(&long)).err(),
        Some(RenderError::LineBudget)
    );
    Ok(())
}

#[test]
fn isupport_display_names_are_bounded() -> TestResult {
    let network = agenc_relay_types::NetworkId::from_bytes([1; 32]);
    let long = "n".repeat(9_000);
    assert_eq!(
        isupport_messages("s", "nick", &long, &network).err(),
        Some(RenderError::InvalidSyntax)
    );
    Ok(())
}

#[test]
fn a_command_over_its_byte_budget_is_refused_before_it_is_built() {
    let long = "x".repeat(MAX_COMMAND_BYTES);
    assert_eq!(
        WireMessage::new("s", "NOTICE", &[long.as_str()], None).err(),
        Some(RenderError::LineBudget)
    );
}

#[test]
fn tag_budgets_bound_a_server_tag_and_the_whole_physical_line() -> TestResult {
    let mut message = WireMessage::new("s", "NOTICE", &["#chan"], Some("hello"))?;
    let oversized = "v".repeat(MAX_SERVER_TAG_DATA_BYTES);
    assert_eq!(
        message
            .add_server_tag("big", Some(oversized.as_str()))
            .err(),
        Some(RenderError::LineBudget)
    );
    // A near-maximal command plus one small tag crosses the physical line.
    let body = "b".repeat(MAX_COMMAND_BYTES - ":s NOTICE #chan :".len());
    let mut full = WireMessage::new("s", "NOTICE", &["#chan"], Some(body.as_str()))?;
    assert!(full.measure().is_ok());
    full.add_server_tag("a", Some("bc"))?;
    assert_eq!(full.measure().err(), Some(RenderError::LineBudget));
    Ok(())
}
