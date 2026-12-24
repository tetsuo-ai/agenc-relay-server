//! Labelled lines and their answers, read as a strict client reads them:
//! every label gets one whole answer, and only one.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{self, BufRead as _, BufReader, Read, Write};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{ArcClient, ClientIo, TestResult, command, failure};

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
    pub(crate) fn are_complete(&self) -> bool {
        self.waiting.is_empty() && self.open.is_empty()
    }

    /// Sorts one line and returns what it says without its marks, if it says
    /// more than how answers begin and end.
    fn take(&mut self, line: &str) -> TestResult<Option<String>> {
        let (label, batch, line) = split_marks(line);
        let framing = (command(&line) == "BATCH")
            .then(|| line.split_once(" BATCH "))
            .flatten()
            .map(|(_, parameters)| parameters.split_once(' ').unwrap_or((parameters, "")));
        match (label, batch, framing) {
            (None, None, None) => {
                self.others.push(line.clone());
                Ok(Some(line))
            }
            (None, Some(name), None) => {
                let (_, answer) = self
                    .open
                    .get_mut(&name)
                    .ok_or_else(|| failure(format!("{name} is not open: {line}")))?;
                answer.lines.push(line.clone());
                Ok(Some(line))
            }
            (None, None, Some((name, _))) if name.starts_with('-') => {
                let (label, answer) = self
                    .open
                    .remove(name.trim_start_matches('-'))
                    .ok_or_else(|| failure(format!("{name} was never open")))?;
                self.complete.insert(label, answer);
                Ok(None)
            }
            (Some(label), None, framing) if self.waiting.remove(&label) => {
                self.begin(label, line.clone(), framing)
            }
            _ => Err(failure(format!("an answer to nothing: {line}"))),
        }
    }

    fn begin(
        &mut self,
        label: String,
        line: String,
        framing: Option<(&str, &str)>,
    ) -> TestResult<Option<String>> {
        let Some((name, contents)) = framing else {
            let answer = Answer {
                batch: None,
                lines: vec![line.clone()],
            };
            let says_something = !answer.is_acknowledgement();
            self.complete.insert(label, answer);
            return Ok(says_something.then_some(line));
        };
        let answer = Answer {
            batch: Some(contents.to_owned()),
            lines: Vec::new(),
        };
        let name = name
            .strip_prefix('+')
            .ok_or_else(|| failure(format!("a label on the end of a batch: {line}")))?;
        match self.open.insert(name.to_owned(), (label, answer)) {
            None => Ok(None),
            Some(_) => Err(failure(format!("two batches of one name: {line}"))),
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
            refused = answers.take(line).map(|_| ());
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
        if !answers.to(&ping)?.contains(&format!(" PONG :{ping}")) {
            return Err(failure(format!(
                "{line}: another answer to PING: {answers:?}"
            )));
        }
        Ok(answers)
    }

    /// Gives every further line a label. The client reads on without the
    /// marks of the answers, and an answer too many ends its connection.
    pub(crate) fn label_every_line(self) -> (Self, SharedAnswers) {
        let answers = SharedAnswers::default();
        let transport = LabellingTransport {
            inner: self.reader,
            answers: answers.clone(),
            sent: 0,
            ready: VecDeque::new(),
        };
        let client = Self {
            reader: BufReader::new(Box::new(transport)),
            ..self
        };
        (client, answers)
    }
}

/// The answers a labelling client received, for its test to look at.
#[derive(Clone, Default)]
pub(crate) struct SharedAnswers(Arc<Mutex<Answers>>);

impl SharedAnswers {
    pub(crate) fn lock(&self) -> MutexGuard<'_, Answers> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A transport under a client that knows nothing of labels.
struct LabellingTransport {
    inner: BufReader<Box<dyn ClientIo>>,
    answers: SharedAnswers,
    sent: usize,
    ready: VecDeque<u8>,
}

impl Write for LabellingTransport {
    /// Expects a whole line, or the end of one, as the client writes them.
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let transport = self.inner.get_mut();
        if bytes == b"\r\n" {
            transport.write_all(bytes)?;
            return Ok(bytes.len());
        }
        self.sent += 1;
        let label = format!("line-{}", self.sent);
        let line = std::str::from_utf8(bytes).map_err(io::Error::other)?;
        transport.write_all(labelled(&label, line).as_bytes())?;
        self.answers.lock().waiting.insert(label);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.get_mut().flush()
    }
}

impl Read for LabellingTransport {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        while self.ready.is_empty() {
            let mut line = String::new();
            if self.inner.read_line(&mut line)? == 0 {
                return Ok(0);
            }
            let line = line.trim_end_matches(['\r', '\n']);
            let content = self.answers.lock().take(line).map_err(io::Error::other)?;
            if let Some(content) = content {
                self.ready.extend(content.bytes().chain(*b"\r\n"));
            }
        }
        self.ready.read(buffer)
    }
}
