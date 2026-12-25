//! Objects in protocol lines (sections 11.1 and 12).
//!
//! An object travels as consecutive lines of the command `CONV`. [`Outgoing`] cuts an object into
//! lines, and [`Incoming`] puts the lines of the other side together again. Both handle the text
//! after the command word. Between a client and its relay it is
//!
//! ```text
//! <id> <total> <offset> :<data>
//! ```
//!
//! and between two relays the words `CALL`, `RETURN` or `NOTIFY` stand before the number.
//!
//! ```
//! use std::sync::Arc;
//!
//! use agenc_relay_conversations::framing::{FramingError, Incoming, Kind, Line, Outgoing};
//!
//! # fn main() -> Result<(), FramingError> {
//! let request: Arc<[u8]> = vec![7; 10_000].into();
//! let lines: Vec<String> = Outgoing::new(Kind::Client, 1, Arc::clone(&request))?.collect();
//! assert_eq!(lines.len(), 2);
//! assert!(lines[1].starts_with("1 10000 6144 :"));
//!
//! let mut incoming = Incoming::new(&[Kind::Client]);
//! let first = incoming.push(&Line::parse(&lines[0])?, 655_360, |_| true)?;
//! assert!(first.is_none());
//! let object = incoming.push(&Line::parse(&lines[1])?, 655_360, |_| true)?;
//! assert_eq!(object.and_then(|object| object.bytes).as_deref(), Some(&*request));
//! # Ok(())
//! # }
//! ```

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::limits::{LINE_BYTES, MAX_LINK_OBJECT_BYTES, MAX_OBJECT_BYTES, MAX_UNANSWERED_REQUESTS};

/// A buffer grows by this much at a time. Whoever announces a long object and does not send it
/// occupies no more memory than this in excess of what it sent.
const GROWTH_BYTES: usize = 65_536;

/// What an object is, as the word before its number says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// A request, an answer or a notice between a client and its relay. It has no word.
    Client,
    /// A [`Call`](crate::service::Call) from an edge to the coordinator.
    Call,
    /// The answer to a call, from the coordinator to an edge. It carries the number of the call.
    Return,
    /// A [`Notify`](crate::service::Notify) from the coordinator to an edge. Its number is 0.
    Notify,
}

impl Kind {
    const fn max_bytes(self) -> usize {
        match self {
            Self::Client | Self::Return => MAX_OBJECT_BYTES,
            Self::Call | Self::Notify => MAX_LINK_OBJECT_BYTES,
        }
    }

    const fn word(self) -> &'static str {
        match self {
            Self::Client => "",
            Self::Call => "CALL ",
            Self::Return => "RETURN ",
            Self::Notify => "NOTIFY ",
        }
    }

    /// Whether an object of this kind may have this number. Requests, calls and their answers
    /// count from 1.
    const fn may_have(self, id: u32) -> bool {
        match self {
            Self::Client => true,
            Self::Call | Self::Return => id != 0,
            Self::Notify => id == 0,
        }
    }
}

/// Cuts an object into the texts of its lines, one at a time.
///
/// The object is shared, so that a notice for many connections exists only once.
#[derive(Clone)]
pub struct Outgoing {
    kind: Kind,
    id: u32,
    object: Arc<[u8]>,
    offset: usize,
}

impl Outgoing {
    /// Starts with the first line. `id` is the number of the request, or 0 for a notice.
    pub fn new(kind: Kind, id: u32, object: Arc<[u8]>) -> Result<Self, FramingError> {
        if object.is_empty() || object.len() > kind.max_bytes() {
            return Err(FramingError::Limit);
        }
        if !kind.may_have(id) {
            return Err(FramingError::Order);
        }
        Ok(Self {
            kind,
            id,
            object,
            offset: 0,
        })
    }
}

impl Iterator for Outgoing {
    type Item = String;

    fn next(&mut self) -> Option<String> {
        let data = self.object.get(self.offset..)?.chunks(LINE_BYTES).next()?;
        let mut line = format!(
            "{}{} {} {} :",
            self.kind.word(),
            self.id,
            self.object.len(),
            self.offset
        );
        URL_SAFE_NO_PAD.encode_string(data, &mut line);
        self.offset += data.len();
        Some(line)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let left = self.object.len() - self.offset;
        let lines = left.div_ceil(LINE_BYTES);
        (lines, Some(lines))
    }
}

/// The length is the number of lines that are left.
impl ExactSizeIterator for Outgoing {}

/// A line that arrived.
#[derive(Clone, Copy)]
pub struct Line<'a> {
    kind: Kind,
    id: u32,
    total: usize,
    offset: usize,
    data: &'a str,
}

impl<'a> Line<'a> {
    /// What the object is.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    /// The number of the object.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Reads the text after the command word.
    pub fn parse(text: &'a str) -> Result<Self, FramingError> {
        let (parameters, data) = text.split_once(" :").ok_or(FramingError::Malformed)?;
        Self::read(parameters.split(' '), data)
    }

    /// Takes the parameters of a line that is already parsed: those before the colon and the one
    /// after it.
    pub fn from_parameters(
        parameters: &'a [impl AsRef<str>],
        trailing: Option<&'a str>,
    ) -> Result<Self, FramingError> {
        let data = trailing.ok_or(FramingError::Malformed)?;
        Self::read(parameters.iter().map(AsRef::as_ref), data)
    }

    fn read(
        parameters: impl Iterator<Item = &'a str>,
        data: &'a str,
    ) -> Result<Self, FramingError> {
        let mut parameters = parameters.peekable();
        let word = parameters.next_if(|first| first.starts_with(|c: char| c.is_ascii_uppercase()));
        let kind = match word {
            None => Kind::Client,
            Some("CALL") => Kind::Call,
            Some("RETURN") => Kind::Return,
            Some("NOTIFY") => Kind::Notify,
            Some(_) => return Err(FramingError::Malformed),
        };
        let mut next = || parameters.next().and_then(number);
        let numbers = (next(), next(), next(), parameters.next());
        let (Some(id), Some(total), Some(offset), None) = numbers else {
            return Err(FramingError::Malformed);
        };
        let size = |number| usize::try_from(number).map_err(|_| FramingError::Limit);
        Ok(Self {
            kind,
            id,
            total: size(total)?,
            offset: size(offset)?,
            data,
        })
    }
}

/// Reads a decimal number without leading zeros and without a sign.
fn number(text: &str) -> Option<u32> {
    let digits = text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    text.parse().ok()
}

/// An object of which every line has arrived.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Received {
    /// What it is.
    pub kind: Kind,
    /// Its number.
    pub id: u32,
    /// Its bytes, or `None` if there was no memory for them.
    pub bytes: Option<Vec<u8>>,
}

/// An object of which lines are missing.
struct Unfinished {
    object: Received,
    total: usize,
    /// How many of its bytes have arrived.
    arrived: usize,
    /// How many bytes the buffer may hold.
    reserved: usize,
}

impl Unfinished {
    const fn new(line: &Line<'_>) -> Self {
        Self {
            object: Received {
                kind: line.kind,
                id: line.id,
                bytes: Some(Vec::new()),
            },
            total: line.total,
            arrived: 0,
            reserved: 0,
        }
    }

    /// Keeps the data of a line. Without memory for it the whole object is given up.
    fn keep(&mut self, data: &[u8], reserve: impl FnOnce(usize) -> bool) {
        let Some(bytes) = &mut self.object.bytes else {
            return;
        };
        if self.arrived + data.len() > self.reserved {
            let growth = GROWTH_BYTES.min(self.total - self.reserved);
            self.reserved += growth;
            let room = self.reserved - self.arrived;
            if !reserve(growth) || bytes.try_reserve_exact(room).is_err() {
                self.object.bytes = None;
                return;
            }
        }
        bytes.extend(data);
    }
}

/// Puts the lines that arrive on one connection together.
pub struct Incoming {
    kinds: &'static [Kind],
    unfinished: Option<Unfinished>,
}

impl Incoming {
    /// Accepts objects of these kinds.
    ///
    /// Clients send and receive [`Kind::Client`], the coordinator receives [`Kind::Call`], and an
    /// edge receives [`Kind::Return`] and [`Kind::Notify`].
    #[must_use]
    pub const fn new(kinds: &'static [Kind]) -> Self {
        Self {
            kinds,
            unfinished: None,
        }
    }

    /// Whether an object has started and not ended. If no line of it arrives for 60 seconds, the
    /// connection has to end.
    #[must_use]
    pub const fn is_unfinished(&self) -> bool {
        self.unfinished.is_some()
    }

    /// Takes the next line. Returns the object when this was its last line.
    ///
    /// An object of more than `limit` bytes is refused with its first line. After an error the
    /// connection has to end.
    ///
    /// Before the buffer grows, `reserve` is asked for the additional bytes. All that it grants for
    /// an object adds up to the length of the object. If it refuses them, what has arrived of the
    /// object is dropped at once. The rest of its lines still has to come, and at the end the
    /// object has no bytes.
    pub fn push(
        &mut self,
        line: &Line<'_>,
        limit: usize,
        reserve: impl FnOnce(usize) -> bool,
    ) -> Result<Option<Received>, FramingError> {
        if !self.kinds.contains(&line.kind) || !line.kind.may_have(line.id) {
            return Err(FramingError::Order);
        }
        if line.total == 0 || line.total > limit.min(line.kind.max_bytes()) {
            return Err(FramingError::Limit);
        }
        let begun = self.unfinished.take();
        let mut unfinished = begun.unwrap_or_else(|| Unfinished::new(line));
        let object = &unfinished.object;
        if (object.kind, object.id, unfinished.total, unfinished.arrived)
            != (line.kind, line.id, line.total, line.offset)
        {
            return Err(FramingError::Order);
        }

        let mut buffer = [0; LINE_BYTES];
        let decoded = URL_SAFE_NO_PAD
            .decode_slice(line.data, &mut buffer)
            .map_err(|_| FramingError::Malformed)?;
        let rest = unfinished.total - unfinished.arrived;
        if decoded != rest.min(LINE_BYTES) {
            return Err(FramingError::Malformed);
        }
        unfinished.keep(buffer.get(..decoded).unwrap_or_default(), reserve);
        unfinished.arrived += decoded;
        if decoded == rest {
            return Ok(Some(unfinished.object));
        }
        self.unfinished = Some(unfinished);
        Ok(None)
    }
}

/// Numbers the requests on the connection of a client. The client and the relay each keep one.
///
/// Requests count from 1 upwards. Answers come in the same order, and at most 8 are outstanding.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestNumbers {
    last_request: u32,
    last_answer: u32,
}

impl RequestNumbers {
    /// The number of the client's next request. There is none while 8 requests are unanswered, or
    /// when all numbers are used up.
    pub fn next_request(&mut self) -> Option<u32> {
        if self.last_request - self.last_answer >= MAX_UNANSWERED_REQUESTS {
            return None;
        }
        self.last_request = self.last_request.checked_add(1)?;
        Some(self.last_request)
    }

    /// Checks, at the relay, the number of a request.
    pub fn check_request(&mut self, id: u32) -> Result<(), FramingError> {
        match self.next_request() {
            Some(expected) if expected == id => Ok(()),
            _ => Err(FramingError::Order),
        }
    }

    /// The number of the relay's next answer. There is none if all requests are answered.
    pub fn next_answer(&mut self) -> Option<u32> {
        if self.last_answer == self.last_request {
            return None;
        }
        self.last_answer += 1;
        Some(self.last_answer)
    }

    /// Checks, at the client, the number of an answer.
    pub fn check_answer(&mut self, id: u32) -> Result<(), FramingError> {
        match self.next_answer() {
            Some(expected) if expected == id => Ok(()),
            _ => Err(FramingError::Order),
        }
    }
}

/// Why an object cannot be sent or a line is refused. Whoever receives such a line ends the
/// connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FramingError {
    /// The line is not in the form of section 11.1, or it carries a wrong number of bytes.
    Malformed,
    /// The line is not the next one of its object, or the number or the kind of the object is
    /// wrong.
    Order,
    /// The object is empty or too long.
    Limit,
}

impl fmt::Display for FramingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Malformed => "malformed line of an object",
            Self::Order => "unexpected line or number of an object",
            Self::Limit => "an object is empty or too long",
        })
    }
}

impl Error for FramingError {}
