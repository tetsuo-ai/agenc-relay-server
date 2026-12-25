//! Binary messages in protocol lines: base64url, cut into chunks of one length.
//!
//! A chunk that is shorter than the others ends the message. A message that would end with a full
//! chunk, or that is empty, ends with `+`.

use std::error::Error;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::Zeroizing;

/// Characters of a full chunk. It stands for 6,144 bytes.
pub const PAYLOAD_CHUNK_CHARACTERS: usize = 8_192;

/// Cuts a message into the parameters of its lines.
#[must_use]
pub fn split_payload(message: &[u8]) -> Vec<Zeroizing<String>> {
    let text = Zeroizing::new(URL_SAFE_NO_PAD.encode(message));
    let mut chunks = Vec::new();
    let mut rest = text.as_str();
    while let Some((chunk, tail)) = rest.split_at_checked(PAYLOAD_CHUNK_CHARACTERS) {
        chunks.push(Zeroizing::new(chunk.to_owned()));
        rest = tail;
    }
    chunks.push(Zeroizing::new(
        if rest.is_empty() { "+" } else { rest }.to_owned(),
    ));
    chunks
}

/// Why a message is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InvalidPayload {
    /// It is longer than allowed.
    TooLong,
    /// It is not base64url.
    Malformed,
}

impl fmt::Display for InvalidPayload {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooLong => "a message is too long",
            Self::Malformed => "a message is not base64url",
        })
    }
}

impl Error for InvalidPayload {}

/// Puts a message together again.
pub struct PayloadJoiner {
    text: Zeroizing<String>,
    limit: usize,
}

impl PayloadJoiner {
    /// Refuses messages that are longer than `limit` bytes.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            text: Zeroizing::new(String::new()),
            limit,
        }
    }

    /// Takes the next chunk. Returns the message when this was the last one.
    pub fn push(&mut self, chunk: &str) -> Result<Option<Zeroizing<Vec<u8>>>, InvalidPayload> {
        let content = if chunk == "+" { "" } else { chunk };
        let length = self.text.len() + content.len();
        if chunk.len() > PAYLOAD_CHUNK_CHARACTERS || length > (self.limit * 4).div_ceil(3) {
            return Err(InvalidPayload::TooLong);
        }
        // A string that grows leaves its old content in memory.
        let mut text = Zeroizing::new(String::with_capacity(length));
        text.push_str(&self.text);
        text.push_str(content);
        self.text = text;
        if chunk.len() == PAYLOAD_CHUNK_CHARACTERS {
            return Ok(None);
        }
        let text = core::mem::replace(&mut self.text, Zeroizing::new(String::new()));
        URL_SAFE_NO_PAD
            .decode(text.as_bytes())
            .map(|message| Some(Zeroizing::new(message)))
            .map_err(|_| InvalidPayload::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_of_any_length_arrives() -> Result<(), InvalidPayload> {
        for length in [0, 1, 6_143, 6_144, 6_145, 12_288, 20_000] {
            let message: Vec<u8> = (0..=250).cycle().take(length).collect();
            let chunks = split_payload(&message);
            assert_eq!(chunks.len(), length / 6_144 + 1);
            let mut joiner = PayloadJoiner::new(20_000);
            let mut joined = None;
            for chunk in &chunks {
                assert!(joined.is_none() && chunk.len() <= PAYLOAD_CHUNK_CHARACTERS);
                joined = joiner.push(chunk)?;
            }
            assert_eq!(joined.as_deref(), Some(&message));
        }
        Ok(())
    }

    #[test]
    fn the_limit_counts_to_the_byte() {
        for limit in 0..=10 {
            for length in 0..=12 {
                let chunks = split_payload(&vec![7; length]);
                let joined = PayloadJoiner::new(limit).push(&chunks[0]);
                assert_eq!(joined.is_ok(), length <= limit, "{length} of {limit} bytes");
            }
        }
    }

    #[test]
    fn a_message_that_is_too_long_or_not_base64url_is_refused() -> Result<(), InvalidPayload> {
        let full = "A".repeat(PAYLOAD_CHUNK_CHARACTERS);
        for (limit, chunk, reason) in [
            (3, "AAAAA", InvalidPayload::TooLong),
            (100_000, &format!("{full}A"), InvalidPayload::TooLong),
            (100, "a=b", InvalidPayload::Malformed),
            (100, "ab+/", InvalidPayload::Malformed),
        ] {
            let refused = PayloadJoiner::new(limit).push(chunk);
            assert_eq!(refused.err(), Some(reason), "{limit}");
        }
        let mut joiner = PayloadJoiner::new(6_144);
        assert!(joiner.push(&full)?.is_none());
        assert_eq!(joiner.push("AAAA").err(), Some(InvalidPayload::TooLong));
        Ok(())
    }
}
