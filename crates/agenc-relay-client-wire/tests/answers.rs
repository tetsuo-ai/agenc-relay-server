#![forbid(unsafe_code)]

//! The marks that tie an answer to the line that asked for it.

use std::error::Error;

use agenc_relay_client_wire::{
    Answer, FramedLine, MAX_SEMANTIC_REPLIES, OutputBudget, ParsedMessage, RenderError,
    ServerFramedLine, WireMessage, parse_message, parse_server_message,
};

type TestResult = Result<(), Box<dyn Error>>;

const SERVER: &str = "server.example";

struct Unlimited;

impl OutputBudget for Unlimited {
    type Permit = ();

    fn try_reserve_exact(&mut self, _bytes: usize) -> Result<Self::Permit, RenderError> {
        Ok(())
    }
}

fn lines(messages: &[WireMessage]) -> Result<Vec<String>, Box<dyn Error>> {
    messages
        .iter()
        .map(|message| {
            let frame = message.measure()?.encode(&mut Unlimited)?;
            Ok(std::str::from_utf8(frame.as_bytes())?.trim_end().to_owned())
        })
        .collect()
}

fn notices(texts: &[&str]) -> Result<Vec<WireMessage>, RenderError> {
    texts
        .iter()
        .map(|text| WireMessage::new(SERVER, "NOTICE", &["alice"], Some(text)))
        .collect()
}

fn request(line: &str) -> Result<ParsedMessage, Box<dyn Error>> {
    parse_message(FramedLine::new(line)?)?.ok_or_else(|| "an empty line".into())
}

fn labelled(line: u64) -> Answer {
    Answer::new(line, Some("m1".to_owned()))
}

#[test]
fn a_labelled_answer_is_one_line_or_one_batch_or_an_acknowledgement() -> TestResult {
    let answer = labelled(7);
    assert_eq!(
        lines(&answer.finish(SERVER, Vec::new())?)?,
        ["@label=m1 :server.example ACK"]
    );
    assert_eq!(
        lines(&answer.finish(SERVER, notices(&["one"])?)?)?,
        ["@label=m1 :server.example NOTICE alice :one"]
    );
    assert_eq!(
        lines(&answer.finish(SERVER, notices(&["one", "two"])?)?)?,
        [
            "@label=m1 :server.example BATCH +r7 labeled-response",
            "@batch=r7 :server.example NOTICE alice :one",
            "@batch=r7 :server.example NOTICE alice :two",
            ":server.example BATCH -r7",
        ]
    );
    Ok(())
}

/// No client sends another label, and none could read it.
#[test]
fn the_label_of_an_answer_has_1_to_64_bytes() -> TestResult {
    for (bytes, is_right) in [(0, false), (1, true), (64, true), (65, false)] {
        let answer = Answer::new(1, Some("m".repeat(bytes)));
        for messages in [notices(&["one"])?, notices(&["one", "two"])?] {
            let marked = answer.finish(SERVER, messages).map(|_| ());
            let expected = if is_right {
                Ok(())
            } else {
                Err(RenderError::InvalidCorrelation)
            };
            assert_eq!(marked, expected, "{bytes}");
        }
    }
    Ok(())
}

#[test]
fn an_answer_to_a_line_without_a_label_has_no_marks() -> TestResult {
    let mut answer = Answer::new(7, None);
    assert!(answer.finish(SERVER, Vec::new())?.is_empty());
    for marked in [
        answer.finish(SERVER, notices(&["one", "two"])?)?,
        answer.part(SERVER, notices(&["one", "two"])?)?,
    ] {
        assert_eq!(marked, notices(&["one", "two"])?);
    }
    Ok(())
}

#[test]
fn the_parts_of_an_answer_share_one_batch() -> TestResult {
    let mut answer = labelled(8);
    assert_eq!(
        lines(&answer.part(SERVER, notices(&["one"])?)?)?,
        [
            "@label=m1 :server.example BATCH +r8 labeled-response",
            "@batch=r8 :server.example NOTICE alice :one",
        ]
    );
    assert_eq!(
        lines(&answer.part(SERVER, notices(&["two"])?)?)?,
        ["@batch=r8 :server.example NOTICE alice :two"]
    );
    assert_eq!(
        lines(&answer.finish(SERVER, notices(&["three"])?)?)?,
        [
            "@batch=r8 :server.example NOTICE alice :three",
            ":server.example BATCH -r8",
        ]
    );
    assert_eq!(
        lines(&answer.finish(SERVER, Vec::new())?)?,
        [":server.example BATCH -r8"]
    );
    Ok(())
}

#[test]
fn a_history_read_has_its_batch_with_and_without_a_label() -> TestResult {
    for (mut answer, opening) in [
        (
            labelled(9),
            "@label=m1 :server.example BATCH +r9 chathistory #garden",
        ),
        (
            Answer::new(9, None),
            ":server.example BATCH +r9 chathistory #garden",
        ),
    ] {
        answer.show_history("#garden");
        assert_eq!(
            lines(&answer.finish(SERVER, Vec::new())?)?,
            [opening, ":server.example BATCH -r9"]
        );
        assert_eq!(
            lines(&answer.part(SERVER, notices(&["old"])?)?)?,
            [opening, "@batch=r9 :server.example NOTICE alice :old"]
        );
        assert_eq!(
            lines(&answer.finish(SERVER, notices(&["new"])?)?)?,
            [
                "@batch=r9 :server.example NOTICE alice :new",
                ":server.example BATCH -r9",
            ]
        );
    }
    Ok(())
}

#[test]
fn a_label_is_repeated_as_it_was_sent_and_never_names_the_batch() -> TestResult {
    let longest = "l".repeat(64);
    let name = format!("r{}", u64::MAX);
    for label in [
        "plain",
        "under_score.and/slash",
        r"a\sb\:c\\d\r\n",
        "\u{e9}t\u{e9}",
        &longest,
    ] {
        let mut message = request(&format!("@label={label} WHO #garden"))?;
        message.address_answer(u64::MAX, true);
        let marked = lines(&message.answer().finish(SERVER, notices(&["one", "two"])?)?)?;
        let [opening, one, two, _closing] = marked.as_slice() else {
            return Err("no batch".into());
        };
        let opening = parse_server_message(ServerFramedLine::new(opening)?)?;
        assert_eq!(opening.tags().label(), Some(label));
        assert_eq!(
            opening.params().middle(),
            [&format!("+{name}"), "labeled-response"]
        );
        for line in [one, two] {
            let line = parse_server_message(ServerFramedLine::new(line)?)?;
            assert_eq!(line.tags().batch(), Some(name.as_str()));
            assert_eq!(line.tags().label(), None);
        }
    }
    Ok(())
}

#[test]
fn a_label_counts_only_for_a_client_that_asked_for_labelled_responses() -> TestResult {
    let mut message = request("@label=m1 PING :x")?;
    message.address_answer(3, false);
    assert_eq!(*message.answer(), Answer::new(3, None));
    message.address_answer(4, true);
    assert_eq!(*message.answer(), labelled(4));
    let mut without = request("@label= PING :x")?;
    without.address_answer(5, true);
    assert_eq!(*without.answer(), Answer::new(5, None));
    Ok(())
}

#[test]
fn a_part_of_an_answer_has_at_most_512_messages() -> TestResult {
    assert_eq!(MAX_SEMANTIC_REPLIES, 512);
    let mut answer = labelled(1);
    let most = vec!["x"; MAX_SEMANTIC_REPLIES];
    assert_eq!(
        answer.finish(SERVER, notices(&most)?)?.len(),
        MAX_SEMANTIC_REPLIES + 2
    );
    let too_many = vec!["x"; MAX_SEMANTIC_REPLIES + 1];
    assert_eq!(
        answer.finish(SERVER, notices(&too_many)?).err(),
        Some(RenderError::TooManyReplies)
    );
    assert_eq!(
        answer.part(SERVER, notices(&too_many)?).err(),
        Some(RenderError::TooManyReplies)
    );
    Ok(())
}

#[test]
fn only_an_answer_sets_the_correlation_tags() -> TestResult {
    let mut message = WireMessage::new(SERVER, "NOTICE", &["alice"], Some("one"))?;
    for tag in ["label", "batch"] {
        assert_eq!(
            message.add_server_tag(tag, Some("r1")),
            Err(RenderError::InvalidSyntax)
        );
    }
    assert_eq!(
        WireMessage::new(SERVER, "BATCH", &["+r1", "labeled-response"], None).err(),
        Some(RenderError::InvalidBatch)
    );
    Ok(())
}

#[test]
fn the_debug_text_of_an_answer_keeps_the_label_out_of_logs() {
    let text = format!("{:?}", Answer::new(2, Some("private-label".to_owned())));
    assert!(text.contains("is_labelled: true"), "{text}");
    assert!(!text.contains("private-label"), "{text}");
}
