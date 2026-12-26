//! Labelled lines and their answers, read as a strict client reads them:
//! every label gets one whole answer, and only one.

use std::collections::{BTreeMap, BTreeSet};

use super::{ArcClient, TestResult, command, failure};

/// The capabilities a client needs for labelled answers.
pub(crate) const LABEL_CAPS: &str = "message-tags batch labeled-response";

/// The whole answer to one labelled line.
#[derive(Debug, Default)]
pub(crate) struct Answer {
    /// What the line that opened its batch says after the name of the batch,
    /// or nothing for an answer of one line.
    pub(crate) batch: Option<String>,
    /// Its lines without the tags that mark them.
    pub(crate) lines: Vec<String>,
}

impl Answer {
    /// Whether the server had nothing to say.
    pub(crate) fn is_acknowledgement(&self) -> bool {
        self.batch.is_none() && self.lines.iter().all(|line| line.ends_with(" ACK"))
    }

    pub(crate) fn contains(&self, text: &str) -> bool {
        self.lines.iter().any(|line| line.contains(text))
    }
}

/// The labels a client sent and what it received since.
#[derive(Debug, Default)]
pub(crate) struct Answers {
    waiting: BTreeSet<String>,
    open: BTreeMap<String, (String, Answer)>,
    complete: BTreeMap<String, Answer>,
    /// The lines that belong to no answer.
    pub(crate) others: Vec<String>,
}

impl Answers {
    fn expect(labels: &[&str]) -> Self {
        Self {
            waiting: labels.iter().map(ToString::to_string).collect(),
            ..Self::default()
        }
    }

    pub(crate) fn to(&self, label: &str) -> TestResult<&Answer> {
        self.complete
            .get(label)
            .ok_or_else(|| failure(format!("no answer to {label}: {self:?}")))
    }

    /// Whether every label has its whole answer.
    fn are_complete(&self) -> bool {
        self.waiting.is_empty() && self.open.is_empty()
    }

    /// Adds one line to the answer that it belongs to.
    fn take(&mut self, line: &str) -> TestResult {
        let (label, batch, line) = split_marks(line);
        let framing = (command(&line) == "BATCH")
            .then(|| line.split_once(" BATCH "))
            .flatten()
            .map(|(_, parameters)| parameters.split_once(' ').unwrap_or((parameters, "")));
        match (label, batch, framing) {
            (None, None, None) => self.others.push(line),
            (None, Some(name), None) => {
                let (_, answer) = self
                    .open
                    .get_mut(&name)
                    .ok_or_else(|| failure(format!("{name} is not open: {line}")))?;
                answer.lines.push(line);
            }
            (None, None, Some((name, _))) if name.starts_with('-') => {
                let (label, answer) = self
                    .open
                    .remove(name.trim_start_matches('-'))
                    .ok_or_else(|| failure(format!("{name} was never open")))?;
                self.complete.insert(label, answer);
            }
            (Some(label), None, framing) if self.waiting.remove(&label) => match framing {
                Some((name, contents)) => self.begin_batch(label, name, contents)?,
                None => {
                    let answer = Answer {
                        batch: None,
                        lines: vec![line],
                    };
                    self.complete.insert(label, answer);
                }
            },
            _ => return Err(failure(format!("an answer to nothing: {line}"))),
        }
        Ok(())
    }

    /// Begins an answer of several lines.
    fn begin_batch(&mut self, label: String, name: &str, contents: &str) -> TestResult {
        let answer = Answer {
            batch: Some(contents.to_owned()),
            lines: Vec::new(),
        };
        let name = name
            .strip_prefix('+')
            .ok_or_else(|| failure(format!("a label on the end of a batch: {name}")))?;
        match self.open.insert(name.to_owned(), (label, answer)) {
            None => Ok(()),
            Some(_) => Err(failure(format!("two batches of one name: {name}"))),
        }
    }
}

/// The label, the batch and the rest of one line.
fn split_marks(line: &str) -> (Option<String>, Option<String>, String) {
    let Some((tags, rest)) = line
        .strip_prefix('@')
        .and_then(|tagged| tagged.split_once(' '))
    else {
        return (None, None, line.to_owned());
    };
    let (mut label, mut batch, mut others) = (None, None, Vec::new());
    for tag in tags.split(';') {
        match tag.split_once('=') {
            Some(("label", value)) => label = Some(value.to_owned()),
            Some(("batch", value)) => batch = Some(value.to_owned()),
            _ => others.push(tag),
        }
    }
    let line = if others.is_empty() {
        rest.to_owned()
    } else {
        format!("@{} {rest}", others.join(";"))
    };
    (label, batch, line)
}

/// `line` with a label among its tags.
fn labelled(label: &str, line: &str) -> String {
    match line.strip_prefix('@') {
        Some(tagged) => format!("@label={label};{tagged}"),
        None => format!("@label={label} {line}"),
    }
}

impl ArcClient {
    pub(crate) fn send_labelled(&mut self, label: &str, line: &str) -> TestResult {
        self.send(&labelled(label, line))
    }

    /// Reads until each of `labels` has its answer.
    pub(crate) fn read_answers(&mut self, labels: &[&str]) -> TestResult<Answers> {
        let mut answers = Answers::expect(labels);
        let mut refused = Ok(());
        let lines = self.read_until(|line| {
            refused = answers.take(line);
            refused.is_err() || answers.are_complete()
        })?;
        refused.map_err(|error| failure(format!("{error}; received {lines:?}")))?;
        Ok(answers)
    }

    /// Sends `line` and a `PING`, both labelled, and reads the answers to
    /// both, whichever comes first.
    pub(crate) fn exchange(&mut self, label: &str, line: &str) -> TestResult<Answers> {
        let ping = format!("{label}-ping");
        self.send_labelled(label, line)?;
        self.send_labelled(&ping, &format!("PING :{ping}"))?;
        let answers = self
            .read_answers(&[label, &ping])
            .map_err(|error| failure(format!("{line}: {error}")))?;
        // A client that sends too much hears so instead.
        let pong = answers.to(&ping)?;
        if !pong.contains(&format!(" PONG :{ping}")) && !pong.contains(" FAIL PING SERVER_BUSY ") {
            return Err(failure(format!(
                "{line}: another answer to PING: {answers:?}"
            )));
        }
        Ok(answers)
    }
}
