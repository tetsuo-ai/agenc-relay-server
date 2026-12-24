#![forbid(unsafe_code)]

use super::*;
use crate::test_support::TestResult;
use agenc_relay_client_wire::{CapabilityState, FramedLine, numeric_reply, parse_message};
use agenc_relay_domain::NicknameValue;

const ROOM: ChannelInstanceId = ChannelInstanceId::from_bytes([5; 16]);
const REQUEST: &str = "KICK #r Last,Absent,First :time";

fn request(line: &str) -> TestResult<ParsedMessage> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "missing request".into())
}

fn requester() -> TestResult<KickRequester> {
    Ok(KickRequester {
        channel: ROOM,
        revision: 7,
        origin: ReplyRequester::new("Owner", &CapabilityState::default(), 0)?,
    })
}

fn source(nick: &str) -> TestResult<SourceView> {
    Ok(SourceView {
        user_id: UserId::from_bytes([9; 16]),
        nickname: NicknameValue::parse(nick)?,
        public_cloak: agenc_relay_testkit::deterministic_cloak(4)?,
        account_label: None,
    })
}

fn removal(name: &str) -> TestResult<WireMessage> {
    let prefix = "owner!u@h.test";
    Ok(WireMessage::new(
        prefix,
        "KICK",
        &["#r", name],
        Some("time"),
    )?)
}

fn absent(name: &str) -> TestResult<WireMessage> {
    let text = "They aren't on that channel";
    Ok(numeric_reply(
        "edge.test",
        441,
        "Owner",
        &[name, "#r"],
        Some(text),
    )?)
}

fn denied() -> TestResult<WireMessage> {
    let text = "Permission denied for channel";
    Ok(numeric_reply(
        "edge.test",
        482,
        "Owner",
        &["#r"],
        Some(text),
    )?)
}

fn agrees(line: &str, removals: &[WireMessage], replies: &[WireMessage]) -> TestResult<bool> {
    Ok(check_evidence(&request(line)?, removals.iter(), replies).is_ok())
}

#[test]
fn a_removal_answers_the_request_that_named_it() -> TestResult {
    let kick = requester()?;
    let original = request(REQUEST)?;
    let other = ChannelInstanceId::from_bytes([3; 16]);
    for (channel, revision, name, reason, expected) in [
        (ROOM, 8, "laST", "time", Some(3)),
        (ROOM, 8, "First", "time", Some(3)),
        (other, 8, "First", "time", None),
        (ROOM, 7, "First", "time", None),
        (ROOM, 8, "First", "other", None),
        (ROOM, 8, "Else", "time", None),
    ] {
        assert_eq!(
            kick.echo_targets(&original, channel, revision, &source(name)?, reason),
            expected,
            "{name} {reason}"
        );
    }
    let without_targets = request("KICK")?;
    assert_eq!(
        kick.echo_targets(&without_targets, ROOM, 9, &source("First")?, ""),
        None
    );
    Ok(())
}

#[test]
fn every_target_is_removed_or_refused_once() -> TestResult {
    let removed = || -> TestResult<_> { Ok([removal("Last")?, removal("First")?]) };
    assert!(agrees(REQUEST, &removed()?, &[absent("Absent")?])?);
    assert!(agrees(REQUEST, &removed()?, &[denied()?])?);
    assert!(agrees(REQUEST, &[removal("Last")?], &[])?);
    assert!(agrees(
        REQUEST,
        &[],
        &[denied()?, absent("First")?, denied()?]
    )?);

    assert!(!agrees(REQUEST, &removed()?, &[absent("First")?])?);
    assert!(!agrees(
        REQUEST,
        &[removal("Last")?, removal("Last")?],
        &[]
    )?);
    assert!(!agrees(
        REQUEST,
        &[],
        &[absent("First")?, absent("First")?]
    )?);
    assert!(!agrees(REQUEST, &removed()?, &[denied()?, denied()?])?);
    Ok(())
}

#[test]
fn lines_about_something_else_decide_no_target() -> TestResult {
    for (command, middle, reason) in [
        ("PART", vec!["#r", "First"], Some("time")),
        ("KICK", vec!["#r", "First"], Some("different")),
        ("KICK", vec!["#r", "Else"], Some("time")),
        ("KICK", vec!["#wrong", "First"], Some("time")),
        ("KICK", vec!["#r"], Some("time")),
    ] {
        let unrelated = WireMessage::new("owner!u@h.test", command, &middle, reason)?;
        assert!(!agrees(REQUEST, &[unrelated], &[])?, "{command} {middle:?}");
    }
    let unknown = WireMessage::new("core.test", "ACK", &[], None)?;
    assert!(!agrees(REQUEST, &[], &[unknown])?);
    assert!(!agrees("KICK", &[], &[])?);
    Ok(())
}
