//! How the answer to one client line is marked.

use std::fmt;

use crate::render::{BATCH_TAG, LABEL_TAG};
use crate::{RenderError, WireMessage};

/// Maximum messages in one part of an answer, without the lines of its batch.
pub const MAX_SEMANTIC_REPLIES: usize = 512;

/// Marks the messages that answer one line of a client.
///
/// A client that asked for labelled responses waits for exactly one message
/// with the label of its line: the only message of the answer, the `BATCH`
/// that opens an answer of several messages, or an `ACK` when there is nothing
/// to say. An answer to a line without a label has no marks. Only what a channel
/// has kept is always a batch, which names the channel.
///
/// The batch is named after the number of the line, which no other open batch
/// of the connection has.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct Answer {
    line: u64,
    label: Option<String>,
    /// The channel whose history the answer shows.
    history_of: Option<String>,
    batch_is_open: bool,
}

impl fmt::Debug for Answer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Answer")
            .field("line", &self.line)
            .field("is_labelled", &self.label.is_some())
            .field("is_history", &self.history_of.is_some())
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
            history_of: None,
            batch_is_open: false,
        }
    }

    /// Lets the answer show the history of a channel.
    pub fn show_history(&mut self, channel: &str) {
        self.history_of = Some(channel.to_owned());
    }

    /// Whether the client waits for a message with the label of its line.
    #[must_use]
    pub const fn is_labelled(&self) -> bool {
        self.label.is_some()
    }

    /// The memory that the label takes.
    pub(crate) fn backing_bytes(&self) -> usize {
        self.label.as_ref().map_or(0, String::capacity)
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
        if self.history_of.is_none() {
            let Some(label) = &self.label else {
                return Ok(messages);
            };
            if messages.is_empty() {
                messages.push(WireMessage::new(prefix, "ACK", &[], None)?);
            }
            if let [message] = messages.as_mut_slice() {
                message.add_correlation_tag(LABEL_TAG, label)?;
                return Ok(messages);
            }
        }
        let opening = self.opening(prefix)?;
        messages = self.close(prefix, messages)?;
        messages.insert(0, opening);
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
        } else if self.label.is_some() || self.history_of.is_some() {
            let opening = self.opening(prefix)?;
            self.attach(&mut messages)?;
            messages.insert(0, opening);
            self.batch_is_open = true;
        }
        Ok(messages)
    }

    fn name(&self) -> String {
        format!("r{}", self.line)
    }

    fn opening(&self, prefix: &str) -> Result<WireMessage, RenderError> {
        let name = format!("+{}", self.name());
        let middle = match &self.history_of {
            Some(channel) => vec![&name, "chathistory", channel],
            None => vec![name.as_str(), "labeled-response"],
        };
        let mut message = WireMessage::with_any_command(prefix, "BATCH", &middle, None)?;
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
        let closing = WireMessage::with_any_command(prefix, "BATCH", &[&name], None)?;
        messages.push(closing);
        Ok(messages)
    }
}

fn check_length(messages: &[WireMessage]) -> Result<(), RenderError> {
    if messages.len() > MAX_SEMANTIC_REPLIES {
        return Err(RenderError::TooManyReplies);
    }
    Ok(())
}
