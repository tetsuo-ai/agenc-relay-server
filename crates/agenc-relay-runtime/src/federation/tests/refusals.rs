#![forbid(unsafe_code)]

use super::*;
use crate::test_support::TestResult;
use agenc_relay_client_wire::numeric_reply;
use agenc_relay_domain::{ChannelTarget, MessageCommand, MessageTarget, MessageText};

const NICKNAME: &str = "Sam";

fn parsed(line: &str) -> TestResult<ParsedMessage> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "missing command".into())
}

fn numeric(code: u16, parameters: &[&str]) -> TestResult<WireMessage> {
    Ok(numeric_reply(
        "hub.example",
        code,
        "sam",
        parameters,
        Some("any text"),
    )?)
}

fn stated(
    request: &ParsedMessage,
    lines: &[WireMessage],
    failed: Option<(&str, &str)>,
) -> Result<Vec<Option<DomainError>>, RuntimeError> {
    let targets = requested_targets(request)?;
    stated_refusals(request, NICKNAME, targets.iter(), lines.iter(), failed)
}

/// Commands for one target as a client sends them and as the coordinator
/// runs them.
fn single_target_commands() -> TestResult<Vec<(&'static str, CanonicalCommand)>> {
    let channel = ChannelNameValue::parse("#room")?;
    let guest = NicknameValue::parse("guest")?;
    let message = |kind, target| MessageCommand::new(kind, vec![target], message_text(kind)?);
    Ok(vec![
        (
            "JOIN #Room",
            CanonicalCommand::join(vec![ChannelTarget::new(channel.clone(), false)])?,
        ),
        (
            "PART #Room",
            CanonicalCommand::part(vec![channel.clone()], None)?,
        ),
        (
            "INVITE Guest #Room",
            CanonicalCommand::invite(guest.clone(), channel.clone()),
        ),
        (
            "KICK #Room Guest",
            CanonicalCommand::kick(channel.clone(), vec![guest.clone()], None)?,
        ),
        (
            "PRIVMSG #Room :hi",
            CanonicalCommand::message(message(
                MessageKind::Privmsg,
                MessageTarget::Channel(channel),
            )?),
        ),
        (
            "TAGMSG Guest",
            CanonicalCommand::message(message(MessageKind::Tagmsg, MessageTarget::User(guest))?),
        ),
    ])
}

fn message_text(kind: MessageKind) -> Result<Option<MessageText>, DomainError> {
    (kind != MessageKind::Tagmsg)
        .then(|| MessageText::parse("hi"))
        .transpose()
}

#[test]
fn a_client_learns_the_same_reason_on_an_edge_as_on_the_coordinator() -> TestResult {
    for (line, command) in single_target_commands()? {
        let request = parsed(line)?;
        let executed = refused_request(&command)?.ok_or("a command with refusals")?;
        let targets = requested_targets(&request)?;
        let target = targets.first().ok_or("no target")?;
        for error in TARGET_REFUSALS {
            let sent = numeric_failure("hub.example", "sam", &executed, error, Some(target))?;
            let failed = (failure_code(error), target.name());
            let read = stated(&request, std::slice::from_ref(&sent), Some(failed))?;
            let [Some(read)] = read.as_slice() else {
                return Err("one refusal expected".into());
            };
            let shown = numeric_failure("hub.example", "sam", &request, *read, Some(target))?;
            assert!(states_the_same(&shown, &sent), "{line} {error:?}");
        }
    }
    Ok(())
}

#[test]
fn refusals_belong_to_the_targets_in_canonical_order() -> TestResult {
    let request = parsed("PRIVMSG Zed,#Calm,Alice :hi")?;
    let lines = [numeric(404, &["#calm"])?, numeric(401, &["zed"])?];
    assert_eq!(
        stated(&request, &lines, None)?,
        [
            Some(DomainError::Forbidden),
            None,
            Some(DomainError::SecretUnavailable)
        ]
    );
    let swapped = [numeric(401, &["zed"])?, numeric(404, &["#calm"])?];
    assert!(stated(&request, &swapped, None).is_err());
    Ok(())
}

#[test]
fn a_line_that_refuses_no_target_of_the_request_is_an_error() -> TestResult {
    let request = parsed("PRIVMSG #Calm,Zed :hi")?;
    let foreign = numeric_reply("hub.example", 404, "other", &["#calm"], Some("text"))?;
    for line in [
        foreign,
        numeric(404, &["#other"])?,
        numeric(401, &["#calm"])?,
        numeric(403, &["zed"])?,
        numeric(412, &[])?,
        numeric(481, &[])?,
        WireMessage::new("hub.example", "ACK", &[], None)?,
    ] {
        assert!(stated(&request, &[line], None).is_err());
    }
    let twice = [numeric(404, &["#calm"])?, numeric(404, &["#calm"])?];
    assert!(stated(&request, &twice, None).is_err());
    Ok(())
}

#[test]
fn a_failed_request_refuses_every_target_and_repeats_the_first_reason() -> TestResult {
    let request = parsed("PART #B,#A")?;
    let lines = || -> TestResult<_> { Ok([numeric(442, &["#a"])?, numeric(403, &["#b"])?]) };
    let both = [
        Some(DomainError::Forbidden),
        Some(DomainError::SecretUnavailable),
    ];
    assert_eq!(
        stated(&request, &lines()?, Some(("NOT_ALLOWED", "#A")))?,
        both
    );
    assert!(
        stated(&request, &lines()?, None).is_err(),
        "no target accepted"
    );
    for failed in [
        ("STALE_STATE", "#a"),
        ("NOT_ALLOWED", "#b"),
        ("NOT_ALLOWED", ""),
    ] {
        assert!(
            stated(&request, &lines()?, Some(failed)).is_err(),
            "{failed:?}"
        );
    }
    let [first, _] = lines()?;
    assert!(stated(&request, &[first], Some(("NOT_ALLOWED", "#a"))).is_err());
    Ok(())
}

#[test]
fn a_request_names_at_most_twenty_targets() -> TestResult {
    let channels = |count: usize| {
        let names: Vec<_> = (0..count).map(|index| format!("#c{index}")).collect();
        parsed(&format!("PART {}", names.join(",")))
    };
    assert_eq!(requested_targets(&channels(20)?)?.len(), 20);
    assert!(requested_targets(&channels(21)?).is_err());
    assert!(requested_targets(&parsed("PART")?).is_err());
    assert!(requested_targets(&parsed("PART #a,,#b")?).is_err());
    Ok(())
}

#[test]
fn a_notice_and_a_command_without_targets_state_no_refusals() -> TestResult {
    let guest = NicknameValue::parse("Guest")?;
    let notice = MessageCommand::new(
        MessageKind::Notice,
        vec![MessageTarget::User(guest.clone())],
        Some(MessageText::parse("hi")?),
    )?;
    for command in [
        CanonicalCommand::message(notice),
        CanonicalCommand::nick(guest),
    ] {
        assert!(refused_request(&command)?.is_none());
    }
    Ok(())
}
