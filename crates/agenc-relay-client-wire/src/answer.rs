//! How the answer to one client line is marked.

use std::fmt;

use crate::{RenderError, WireMessage};

/// Maximum messages in one part of an answer, without the lines of its batch.
pub const MAX_SEMANTIC_REPLIES: usize = 512;

const LABEL_TAG: &str = "label";
const BATCH_TAG: &str = "batch";

/// Marks the messages that answer one line of a client.
///
/// A client that asked for labelled responses waits for exactly one message
/// with the label of its line: the only message of the answer, the `BATCH`
/// that opens an answer of several messages, or an `ACK` when there is nothing
/// to say. An answer to a line without a label has no marks.
///
/// The batch is named after the number of the line, which no other open batch
/// of the connection has.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct Answer {
    line: u64,
    label: Option<String>,
    parts: u32,
    batch_is_open: bool,
}

impl fmt::Debug for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Answer")
            .field("line", &self.line)
            .field("is_labelled", &self.label.is_some())
            .field("parts", &self.parts)
            .field("batch_is_open", &self.batch_is_open)
            .finish()
    }
}

impl Answer {
    /// The answer to line number `line` of a connection. `label` is the label
    /// of the line, if its client asked for labelled responses.
    #[must_use]
    pub const fn new(line: u64, label: Option<String>) -> Self {
        Self {
            line,
            label,
            parts: 0,
            batch_is_open: false,
        }
    }

    /// Whether the client waits for a message with the label of its line.
    #[must_use]
    pub const fn is_labelled(&self) -> bool {
        self.label.is_some()
    }

    /// How many parts were marked so far, without the last.
    #[must_use]
    pub const fn parts(&self) -> u32 {
        self.parts
    }

    /// Whether the batch of the answer was opened and not closed yet.
    #[must_use]
    pub const fn is_open(&self) -> bool {
        self.batch_is_open
    }

    /// Marks the rest of the answer: all of it, unless parts went before.
    pub fn finish(
        &self,
        prefix: &str,
        mut messages: Vec<WireMessage>,
    ) -> Result<Vec<WireMessage>, RenderError> {
        check_length(&messages)?;
        if self.batch_is_open {
            return self.close(prefix, messages);
        }
        let Some(label) = &self.label else {
            return Ok(messages);
        };
        match messages.as_mut_slice() {
            [] => {
                let mut acknowledgement = WireMessage::new(prefix, "ACK", &[], None)?;
                acknowledgement.add_correlation_tag(LABEL_TAG, label)?;
                messages.push(acknowledgement);
            }
            [message] => message.add_correlation_tag(LABEL_TAG, label)?,
            _ => {
                let opening = self.opening(prefix, &["labeled-response"])?;
                messages = self.close(prefix, messages)?;
                messages.insert(0, opening);
            }
        }
        Ok(messages)
    }

    /// Marks one part of the answer, which is not the last.
    pub fn part(
        &mut self,
        prefix: &str,
        mut messages: Vec<WireMessage>,
    ) -> Result<Vec<WireMessage>, RenderError> {
        check_length(&messages)?;
        if self.batch_is_open {
            self.attach(&mut messages)?;
        } else if self.label.is_some() {
            let opening = self.opening(prefix, &["labeled-response"])?;
            self.attach(&mut messages)?;
            messages.insert(0, opening);
            self.batch_is_open = true;
        }
        self.parts = self.parts.saturating_add(1);
        Ok(messages)
    }

    /// Opens the batch of a history read, which names its channel and is there
    /// without a label too.
    pub fn open_history(
        &mut self,
        prefix: &str,
        channel: &str,
    ) -> Result<WireMessage, RenderError> {
        if self.batch_is_open {
            return Err(RenderError::InvalidBatch);
        }
        let opening = self.opening(prefix, &["chathistory", channel])?;
        self.batch_is_open = true;
        Ok(opening)
    }

    fn name(&self) -> String {
        format!("r{}", self.line)
    }

    fn opening(&self, prefix: &str, contents: &[&str]) -> Result<WireMessage, RenderError> {
        let name = format!("+{}", self.name());
        let mut middle = vec![name.as_str()];
        middle.extend_from_slice(contents);
        let mut message = WireMessage::new_registered(prefix, "BATCH", &middle, None)?;
        if let Some(label) = &self.label {
            message.add_correlation_tag(LABEL_TAG, label)?;
        }
        Ok(message)
    }

    fn attach(&self, messages: &mut [WireMessage]) -> Result<(), RenderError> {
        let name = self.name();
        messages
            .iter_mut()
            .try_for_each(|message| message.add_correlation_tag(BATCH_TAG, &name))
    }

    fn close(
        &self,
        prefix: &str,
        mut messages: Vec<WireMessage>,
    ) -> Result<Vec<WireMessage>, RenderError> {
        self.attach(&mut messages)?;
        let name = format!("-{}", self.name());
        messages.push(WireMessage::new_registered(
            prefix,
            "BATCH",
            &[&name],
            None,
        )?);
        Ok(messages)
    }
}

fn check_length(messages: &[WireMessage]) -> Result<(), RenderError> {
    if messages.len() > MAX_SEMANTIC_REPLIES {
        return Err(RenderError::TooManyReplies);
    }
    Ok(())
}
