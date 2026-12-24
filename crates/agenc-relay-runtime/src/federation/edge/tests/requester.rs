#![forbid(unsafe_code)]

use super::*;
use crate::test_support::{TestResult, negotiated_capabilities};
use agenc_relay_client_wire::{
    FramedLine, OutputBudget, RenderError, numeric_reply, parse_message,
};

const PREFIX: &str = "edge.example";

fn parsed(line: &str) -> TestResult<ParsedMessage> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "missing command".into())
}

fn requester(unknown: u32, capabilities: &[&str]) -> TestResult<ReplyRequester> {
    Ok(ReplyRequester::new(
        "Sam",
        &negotiated_capabilities(capabilities)?,
        unknown,
    )?)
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

fn committed() -> ResultArm {
    ResultArm::Committed {
        resulting_state_generation: 4,
    }
}

fn failed(code: &str, context: &str) -> ResultArm {
    ResultArm::Failed {
        code: code.to_owned(),
        context: context.to_owned(),
    }
}

struct AnyBudget;

impl OutputBudget for AnyBudget {
    type Permit = ();

    fn try_reserve_exact(&mut self, _bytes: usize) -> Result<Self::Permit, RenderError> {
        Ok(())
    }
}

fn text(line: &WireMessage) -> TestResult<String> {
    let encoded = line.measure()?.encode(&mut AnyBudget)?;
    let text = std::str::from_utf8(encoded.as_bytes())?;
    Ok(text.trim_end().to_owned())
}

/// The lines that the client gets, without the prefix of the edge.
fn shown(
    requester: &ReplyRequester,
    line: &str,
    arm: &ResultArm,
    mut replies: Vec<WireMessage>,
) -> TestResult<Vec<String>> {
    requester
        .project(PREFIX, &parsed(line)?, arm, &mut replies)
        .map_err(|violation| format!("{violation:?}"))?;
    replies
        .iter()
        .map(|reply| {
            let line = text(reply)?;
            let shown = line
                .strip_prefix(":edge.example ")
                .ok_or("a foreign prefix")?;
            Ok(shown.to_owned())
        })
        .collect()
}

#[test]
fn refusals_use_the_names_as_the_client_wrote_them() -> TestResult {
    let plain = requester(0, &[])?;
    assert_eq!(
        shown(
            &plain,
            "PRIVMSG Zed,#Calm,Alice :hi",
            &committed(),
            vec![numeric(404, &["#calm"])?, numeric(401, &["zed"])?],
        )?,
        [
            "404 Sam #Calm :Cannot send to channel",
            "401 Sam Zed :No such nick"
        ]
    );
    assert_eq!(
        shown(
            &plain,
            "KICK #Room Zed,Alice",
            &failed("STALE_STATE", "alice"),
            vec![
                numeric(441, &["alice", "#room"])?,
                numeric(482, &["#room"])?
            ],
        )?,
        [
            "441 Sam Alice #Room :They aren't on that channel",
            "482 Sam #Room :Permission denied for channel"
        ]
    );
    assert_eq!(
        shown(
            &plain,
            "INVITE Zed #Room",
            &failed("STALE_STATE", "zed"),
            vec![numeric(401, &["zed"])?],
        )?,
        ["401 Sam Zed :No such nick"]
    );
    Ok(())
}

#[test]
fn refusals_use_the_dialect_of_the_client() -> TestResult {
    let line = "TAGMSG Zed";
    let busy = || -> TestResult<_> { Ok(vec![numeric(263, &["TAGMSG"])?]) };
    let arm = failed("TOO_LARGE", "zed");
    assert_eq!(
        shown(&requester(0, &["standard-replies"])?, line, &arm, busy()?)?,
        ["FAIL TAGMSG SERVER_BUSY :Server is busy"]
    );
    assert_eq!(
        shown(&requester(0, &[])?, line, &arm, busy()?)?,
        ["263 Sam TAGMSG :Please wait a while and try again."]
    );
    Ok(())
}

#[test]
fn channels_unknown_to_the_edge_are_refused_in_the_order_of_the_request() -> TestResult {
    let requester = requester(0b010, &["standard-replies"])?;
    assert_eq!(
        shown(
            &requester,
            "PART #z,#a,#b",
            &committed(),
            vec![numeric(442, &["#z"])?],
        )?,
        [
            "403 Sam #b :No such channel",
            "442 Sam #z :You're not on that channel"
        ]
    );
    assert_eq!(
        shown(
            &requester,
            "PART #z,#a,#b",
            &failed("STALE_STATE", "#a"),
            vec![numeric(403, &["#a"])?, numeric(442, &["#z"])?],
        )?,
        [
            "403 Sam #a :No such channel",
            "403 Sam #b :No such channel",
            "442 Sam #z :You're not on that channel"
        ]
    );
    let mut refused = vec![numeric(403, &["#b"])?];
    assert_eq!(
        requester.project(
            PREFIX,
            &parsed("PART #z,#a,#b")?,
            &committed(),
            &mut refused
        ),
        Err(Violation::Consistency),
        "the coordinator was not asked about #b"
    );
    Ok(())
}

#[test]
fn a_failure_without_lines_refuses_the_command_as_a_whole() -> TestResult {
    let requester = requester(0b01, &[])?;
    for code in ["NOT_ALLOWED", "STALE_STATE", "SERVER_BUSY"] {
        assert!(shown(&requester, "PART #a,#b", &failed(code, ""), Vec::new())?.is_empty());
    }
    let page = ResultArm::NoContent;
    assert!(shown(&requester, "PART #a,#b", &page, Vec::new()).is_err());
    Ok(())
}

#[test]
fn nobody_answers_a_notice() -> TestResult {
    let requester = requester(0b01, &["labeled-response", "message-tags", "batch"])?;
    let line = "NOTICE #a,Sam :hi";
    for arm in [ResultArm::NoContent, committed(), failed("STALE_STATE", "")] {
        assert!(shown(&requester, line, &arm, Vec::new())?.is_empty());
        let refused = vec![numeric(401, &["sam"])?];
        assert!(shown(&requester, line, &arm, refused).is_err());
    }
    let answer = requester.unknown_targets(PREFIX, &parsed("NOTICE #a :hi")?)?;
    assert!(answer.is_empty());
    Ok(())
}

#[test]
fn a_request_without_a_known_target_gets_one_labeled_answer() -> TestResult {
    let capabilities = negotiated_capabilities(&["labeled-response", "message-tags", "batch"])?;
    let requester = ReplyRequester::new("Sam", &capabilities, 0b11)?;
    let request = parsed("@label=one PRIVMSG #B,#A :hi")?;
    let answer = requester.unknown_targets(PREFIX, &request)?;
    let commands: Vec<_> = answer.iter().map(WireMessage::command).collect();
    assert_eq!(commands, ["BATCH", "403", "403", "BATCH"]);
    let labeled: Vec<_> = answer.iter().map(text).collect::<TestResult<_>>()?;
    assert_eq!(
        labeled
            .iter()
            .filter(|line| line.starts_with("@label=one "))
            .count(),
        1,
        "{labeled:?}"
    );
    Ok(())
}

#[test]
fn a_nickname_longer_than_any_registered_one_is_refused() -> TestResult {
    let capabilities = negotiated_capabilities(&[])?;
    assert!(ReplyRequester::new(&"X".repeat(33), &capabilities, 0).is_err());
    Ok(())
}
