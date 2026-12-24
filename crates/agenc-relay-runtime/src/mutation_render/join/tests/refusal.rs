//! Original response dialect, canonical order and exact recipient scope.
#![forbid(unsafe_code)]
use super::*;
use agenc_relay_client_wire::{
    CapRequestReply, CapabilityProfile, CapabilitySpec, CapabilityState, FramedLine, numeric_reply,
    parse_message,
};
type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn input() -> Result<(JoinRequester, ParsedMessage)> {
    let profile = CapabilityProfile::new(vec![CapabilitySpec::new("standard-replies", None)?])?;
    let mut caps = CapabilityState::default();
    caps.ls(Some("302"), &profile)?;
    assert!(matches!(
        caps.request("standard-replies", &profile)?,
        CapRequestReply::Ack(_)
    ));
    let requester = JoinRequester {
        nickname: NicknameValue::parse("Ada")?,
        replies: StandardReplies::negotiated(&caps),
    };
    caps.request("-standard-replies", &profile)?;
    assert!(!caps.enabled("standard-replies"));
    let request =
        parse_message(FramedLine::new("JOIN #Third,#First,#Second")?)?.ok_or("missing JOIN")?;
    Ok((requester, request))
}

fn row(code: u16, nick: &str, operands: &[&str]) -> Result<WireMessage> {
    Ok(numeric_reply(
        "edge.test",
        code,
        nick,
        operands,
        Some("public description"),
    )?)
}

#[test]
fn reordered_and_interleaved_results_project_the_same_original_refusals() -> Result {
    let (requester, request) = input()?;
    for reordered in [false, true] {
        let mut frames = vec![
            row(403, "Ada", &["#first"])?,
            row(331, "Ada", &["#second"])?,
            row(471, "Ada", &["#third"])?,
        ];
        if reordered {
            frames.swap(0, 1);
        }
        requester.project_covered("edge.test", &request, &mut frames, None)?;
        let refusals: Vec<_> = frames.iter().filter(|frame| !is_topic(frame)).collect();
        let [secret, full] = refusals.as_slice() else {
            return Err("expected both refusals".into());
        };
        assert_eq!(secret.command(), "FAIL");
        assert_eq!(secret.middle(), ["JOIN", "SECRET_UNAVAILABLE", "#First"]);
        assert_eq!(full.command(), "471");
        assert_eq!(full.middle(), ["Ada", "#Third"]);
    }
    Ok(())
}

#[test]
fn an_entirely_refused_join_matches_its_first_arm_and_every_requested_target() -> Result {
    let (requester, request) = input()?;
    let denied = || -> Result<Vec<WireMessage>> {
        Ok(vec![
            row(443, "Ada", &["Ada", "#first"])?,
            row(403, "Ada", &["#second"])?,
            row(263, "Ada", &["JOIN"])?,
        ])
    };
    let project = |mut frames: Vec<WireMessage>, failed| {
        requester.project_covered("edge.test", &request, &mut frames, failed)
    };
    for first in ["BAD_STATE", "NOT_ALLOWED"] {
        project(denied()?, Some((first, "#FIRST")))?;
    }
    for wrong in [
        Some(("SECRET_UNAVAILABLE", "#first")),
        Some(("BAD_STATE", "#second")),
        None,
    ] {
        assert!(project(denied()?, wrong).is_err(), "{wrong:?}");
    }
    let member = || row(443, "Ada", &["Ada", "#first"]);
    let busy = || row(263, "Ada", &["JOIN"]);
    for frames in [
        vec![member()?],
        vec![member()?, row(403, "Ada", &["#first"])?, busy()?],
        vec![member()?, row(403, "Ada", &["#foreign"])?, busy()?],
        vec![member()?, row(403, "other", &["#second"])?, busy()?],
    ] {
        assert!(project(frames, Some(("BAD_STATE", "#first"))).is_err());
    }
    Ok(())
}

#[test]
fn a_channel_is_either_joined_or_refused() -> Result {
    let (requester, request) = input()?;
    let joined = || row(331, "Ada", &["#first"]);
    for mut frames in [
        vec![
            joined()?,
            row(403, "Ada", &["#first"])?,
            row(403, "Ada", &["#second"])?,
        ],
        vec![joined()?, row(403, "Ada", &["#second"])?],
    ] {
        assert!(
            requester
                .project_covered("edge.test", &request, &mut frames, None)
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn a_topic_may_withhold_its_setter_and_a_present_setter_belongs_to_the_preceding_topic() -> Result {
    let (requester, request) = input()?;
    let topic = || row(332, "Ada", &["#first"]);
    let setter = || numeric_reply("edge.test", 333, "Ada", &["#first", "owner", "123"], None);
    let bare = || {
        numeric_reply(
            "edge.test",
            332,
            "Ada",
            &["#second"],
            Some("a topic without a setter row"),
        )
    };
    let refusal = || row(403, "Ada", &["#third"]);
    for mut permitted in [
        vec![topic()?, setter()?, bare()?, refusal()?],
        vec![topic()?, setter()?, refusal()?, bare()?],
    ] {
        requester.project_covered("edge.test", &request, &mut permitted, None)?;
    }
    for mut malformed in [
        vec![setter()?, topic()?, bare()?, refusal()?],
        vec![topic()?, refusal()?, setter()?, bare()?],
        vec![topic()?, bare()?, setter()?, refusal()?],
        vec![topic()?, setter()?, setter()?, bare()?, refusal()?],
    ] {
        assert!(
            requester
                .project_covered("edge.test", &request, &mut malformed, None)
                .is_err()
        );
    }
    Ok(())
}
