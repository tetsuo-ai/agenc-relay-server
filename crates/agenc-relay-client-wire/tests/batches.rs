#![forbid(unsafe_code)]

//! Batch references, nesting and history batches.

use std::error::Error;

use agenc_relay_client_wire::{
    BatchStack, CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState, OutputBudget,
    RenderError, WireMessage, labeled_response,
};

struct TestBudget;

impl OutputBudget for TestBudget {
    type Permit = ();

    fn try_reserve_exact(&mut self, _bytes: usize) -> Result<Self::Permit, RenderError> {
        Ok(())
    }
}

#[test]
fn nested_batch_boundaries_reference_the_same_live_parent() -> Result<(), Box<dyn Error>> {
    let profile = CapabilityProfile::new(vec![
        CapabilitySpec::new("batch", None)?,
        CapabilitySpec::new("labeled-response", None)?,
    ])?;
    let mut capabilities = CapabilityState::default();
    capabilities.ls(Some("302"), &profile)?;
    assert!(matches!(
        capabilities.request("batch labeled-response", &profile)?,
        CapRequestReply::Ack(_)
    ));

    let mut batches = BatchStack::default();
    let outer_open = batches.open(&capabilities, "server.example", "outer", "outer-label")?;
    let inner_open = batches.open(&capabilities, "server.example", "inner", "inner-label")?;
    let inner_close = batches.close("server.example", "inner")?;
    let outer_close = batches.close("server.example", "outer")?;

    let mut budget = TestBudget;
    let rendered = outer_open.measure()?.encode(&mut budget)?;
    assert_eq!(
        rendered.as_bytes(),
        b"@label=outer-label :server.example BATCH +outer labeled-response\r\n"
    );
    let rendered = inner_open.measure()?.encode(&mut budget)?;
    assert_eq!(
        rendered.as_bytes(),
        b"@batch=outer;label=inner-label :server.example BATCH +inner labeled-response\r\n"
    );
    let rendered = inner_close.measure()?.encode(&mut budget)?;
    assert_eq!(
        rendered.as_bytes(),
        b"@batch=outer :server.example BATCH -inner\r\n"
    );
    let rendered = outer_close.measure()?.encode(&mut budget)?;
    assert_eq!(rendered.as_bytes(), b":server.example BATCH -outer\r\n");
    Ok(())
}

#[test]
fn batch_references_accept_only_ascii_letters_digits_and_hyphens() -> Result<(), Box<dyn Error>> {
    let profile = CapabilityProfile::new(vec![
        CapabilitySpec::new("batch", None)?,
        CapabilitySpec::new("labeled-response", None)?,
    ])?;
    let mut capabilities = CapabilityState::default();
    capabilities.ls(Some("302"), &profile)?;
    assert!(matches!(
        capabilities.request("batch labeled-response", &profile)?,
        CapRequestReply::Ack(_)
    ));

    for invalid in ["", "with_underscore", "vendor/reference", "nonascii-é"] {
        let mut batches = BatchStack::default();
        assert_eq!(
            batches
                .open(&capabilities, "server.example", invalid, "opaque/label")
                .err(),
            Some(RenderError::InvalidCorrelation),
            "{invalid:?}",
        );
        assert_eq!(batches.depth(), 0);
    }

    let mut batches = BatchStack::default();
    let _opening = batches.open(
        &capabilities,
        "server.example",
        "Letters-0123456789",
        "opaque/label",
    )?;
    assert_eq!(batches.depth(), 1);
    Ok(())
}

fn history_capabilities() -> Result<CapabilityState, Box<dyn Error>> {
    let names = [
        "message-tags",
        "batch",
        "server-time",
        "message-ids",
        "draft/chathistory",
        "labeled-response",
    ];
    let profile = CapabilityProfile::new(
        names
            .iter()
            .map(|name| CapabilitySpec::new(name, None))
            .collect::<Result<Vec<_>, _>>()?,
    )?;
    let mut state = CapabilityState::default();
    assert!(matches!(
        state.request(&names.join(" "), &profile)?,
        CapRequestReply::Ack(_)
    ));
    Ok(state)
}

#[test]
fn history_batches_require_capability_unique_ids_and_owned_correlation()
-> Result<(), Box<dyn Error>> {
    let mut stack = BatchStack::default();
    let caps = history_capabilities()?;
    assert_eq!(
        stack.open_history(&CapabilityState::default(), "node.test", "h1", "#history"),
        Err(RenderError::CapabilityRequired)
    );
    let opening = stack.open_history(&caps, "node.test", "h1", "#history")?;
    let labeled = labeled_response(&caps, "node.test", Some("original"), None, vec![opening])?;
    assert_eq!(labeled.messages().len(), 1);
    assert_eq!(
        stack.open_history(&caps, "node.test", "h1", "#history"),
        Err(RenderError::InvalidBatch)
    );
    let mut message = WireMessage::new("sender!user@host", "PRIVMSG", &["#history"], Some("body"))?;
    assert_eq!(
        message.add_server_tag("batch", Some("h1")),
        Err(RenderError::InvalidSyntax)
    );
    stack.attach("h1", &mut message)?;
    message.measure()?;
    let _close = stack.close("node.test", "h1")?;
    assert_eq!(
        stack.attach("h1", &mut message),
        Err(RenderError::InvalidBatch)
    );
    assert_eq!(stack.depth(), 0);
    Ok(())
}
