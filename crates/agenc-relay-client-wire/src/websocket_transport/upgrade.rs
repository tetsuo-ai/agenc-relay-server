//! The HTTP request with which a client asks for a WebSocket, and the answer.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::WebSocketSubprotocol;

/// The longest request with all its line ends.
pub const HTTP_UPGRADE_BYTES: usize = 2_048 + 16_384 + 4;
const REQUEST_LINE_BYTES: usize = 2_048;
const HEADER_LINE_BYTES: usize = 4_096;
const HEADER_BYTES: usize = 16_384;
const HEADER_FIELDS: usize = 64;

/// Why the relay refuses a request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpgradeError {
    /// The request is no request for a WebSocket, or has something that it cannot have.
    Malformed,
    /// The configuration does not allow the origin.
    Origin,
    /// The path is not `/arc`.
    Endpoint,
    /// The method is not `GET`.
    Method,
    /// The client does not want version 13.
    Version,
    /// A header field is too long, or there are too many.
    Headers,
    /// The request line is too long.
    RequestLine,
    /// The request did not come in time.
    Timeout,
}

impl UpgradeError {
    /// The answer to the client. It has nothing from the request.
    #[must_use]
    pub const fn response(self) -> &'static [u8] {
        match self {
            Self::Malformed => b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            Self::Origin => b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            Self::Endpoint => b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            Self::Method => b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            Self::Version => b"HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            Self::Headers => b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            Self::RequestLine => b"HTTP/1.1 414 URI Too Long\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            Self::Timeout => b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
        }
    }
}

/// What a request says. The caller has to look at the origin.
pub struct UpgradeRequest<'a> {
    key: &'a [u8; 24],
    origin: Option<&'a str>,
    protocol: WebSocketSubprotocol,
}

impl UpgradeRequest<'_> {
    /// The key, from which the accept value is made.
    #[must_use]
    pub const fn key(&self) -> &[u8; 24] {
        self.key
    }

    /// The origin, if the request has one.
    #[must_use]
    pub const fn origin(&self) -> Option<&str> {
        self.origin
    }

    /// The first subprotocol in the list of the client that the relay knows.
    #[must_use]
    pub const fn subprotocol(&self) -> WebSocketSubprotocol {
        self.protocol
    }
}

#[derive(Default)]
struct Fields<'a> {
    seen: u16,
    host: bool,
    upgrade: bool,
    connection: bool,
    key: Option<&'a [u8; 24]>,
    version: bool,
    origin: Option<&'a str>,
    protocol: Option<WebSocketSubprotocol>,
}

/// Reads a request, or `None` if more bytes are needed. The limits of a line do not count its line
/// end, but that of all header fields counts them and the empty line.
pub fn parse_upgrade(input: &[u8]) -> Result<Option<UpgradeRequest<'_>>, UpgradeError> {
    let Some(end) = request_line(input)? else {
        return Ok(None);
    };
    let start = end + 2;
    let mut offset = start;
    let mut fields = Fields::default();
    let mut count = 0_usize;
    loop {
        let remaining = input.get(offset..).ok_or(UpgradeError::Malformed)?;
        if input.len().saturating_sub(start) > HEADER_BYTES {
            return Err(UpgradeError::Headers);
        }
        let Some(length) = line_end(remaining)? else {
            return if remaining.len() > HEADER_LINE_BYTES + 1 {
                Err(UpgradeError::Headers)
            } else {
                Ok(None)
            };
        };
        if length > HEADER_LINE_BYTES {
            return Err(UpgradeError::Headers);
        }
        offset += length + 2;
        if length == 0 {
            if offset != input.len() {
                return Err(UpgradeError::Malformed);
            }
            break;
        }
        count += 1;
        if count > HEADER_FIELDS {
            return Err(UpgradeError::Headers);
        }
        fields.accept(remaining.get(..length).ok_or(UpgradeError::Malformed)?)?;
    }
    fields.finish().map(Some)
}

fn request_line(input: &[u8]) -> Result<Option<usize>, UpgradeError> {
    let Some(end) = line_end(input)? else {
        return if input.len() > REQUEST_LINE_BYTES + 1 {
            Err(UpgradeError::RequestLine)
        } else {
            Ok(None)
        };
    };
    if end > REQUEST_LINE_BYTES {
        return Err(UpgradeError::RequestLine);
    }
    let line = input.get(..end).ok_or(UpgradeError::Malformed)?;
    let mut parts = line.split(|byte| *byte == b' ');
    if parts.next() != Some(b"GET".as_slice()) {
        return Err(UpgradeError::Method);
    }
    if parts.next() != Some(b"/arc".as_slice()) {
        return Err(UpgradeError::Endpoint);
    }
    if parts.next() != Some(b"HTTP/1.1".as_slice()) || parts.next().is_some() {
        return Err(UpgradeError::Malformed);
    }
    Ok(Some(end))
}

fn line_end(bytes: &[u8]) -> Result<Option<usize>, UpgradeError> {
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' {
            return Err(UpgradeError::Malformed);
        }
        if *byte == b'\r' {
            return match bytes.get(index + 1) {
                Some(b'\n') => Ok(Some(index)),
                Some(_) => Err(UpgradeError::Malformed),
                None => Ok(None),
            };
        }
    }
    Ok(None)
}

impl<'a> Fields<'a> {
    fn finish(self) -> Result<UpgradeRequest<'a>, UpgradeError> {
        if !self.host || !self.upgrade || !self.connection {
            return Err(UpgradeError::Malformed);
        }
        if !self.version {
            return Err(UpgradeError::Version);
        }
        Ok(UpgradeRequest {
            key: self.key.ok_or(UpgradeError::Malformed)?,
            origin: self.origin,
            protocol: self.protocol.ok_or(UpgradeError::Malformed)?,
        })
    }

    fn protocols(&mut self, value: &[u8]) -> Result<(), UpgradeError> {
        for token in tokens(value)? {
            let selected = match token {
                b"text.ircv3.net" => Some(WebSocketSubprotocol::TextIrcv3),
                b"binary.ircv3.net" => Some(WebSocketSubprotocol::BinaryIrcv3),
                _ => None,
            };
            if self.protocol.is_none() {
                self.protocol = selected;
            }
        }
        Ok(())
    }

    fn singleton(&mut self, bit: u16) -> Result<(), UpgradeError> {
        if self.seen & bit != 0 {
            return Err(UpgradeError::Malformed);
        }
        self.seen |= bit;
        Ok(())
    }

    fn accept(&mut self, line: &'a [u8]) -> Result<(), UpgradeError> {
        let (name, value) = header_field(line)?;
        reject_http_authority(name)?;
        if name.eq_ignore_ascii_case(b"host") {
            self.singleton(1)?;
            validate_host(value)?;
            self.host = true;
        } else if name.eq_ignore_ascii_case(b"upgrade") {
            self.upgrade |= tokens(value)?.any(|token| token.eq_ignore_ascii_case(b"websocket"));
        } else if name.eq_ignore_ascii_case(b"connection") {
            self.connection |= tokens(value)?.any(|token| token.eq_ignore_ascii_case(b"upgrade"));
        } else if name.eq_ignore_ascii_case(b"sec-websocket-key") {
            self.singleton(2)?;
            let key = decode_key(value)?;
            self.key = Some(key);
        } else if name.eq_ignore_ascii_case(b"sec-websocket-version") {
            self.singleton(4)?;
            require_version(value)?;
            self.version = true;
        } else if name.eq_ignore_ascii_case(b"origin") {
            self.singleton(8)?;
            self.origin = Some(std::str::from_utf8(value).map_err(|_| UpgradeError::Malformed)?);
        } else if name.eq_ignore_ascii_case(b"sec-websocket-protocol") {
            self.protocols(value)?;
        } else if name.eq_ignore_ascii_case(b"content-length") {
            self.singleton(16)?;
            if value != b"0" {
                return Err(UpgradeError::Malformed);
            }
        }
        // Other fields, among them the offers of extensions, change nothing.
        Ok(())
    }
}

fn require_version(value: &[u8]) -> Result<(), UpgradeError> {
    if value != b"13" {
        return Err(UpgradeError::Version);
    }
    Ok(())
}

fn validate_host(value: &[u8]) -> Result<(), UpgradeError> {
    let value = std::str::from_utf8(value).map_err(|_| UpgradeError::Malformed)?;
    if let Some(literal) = value.strip_prefix('[') {
        let (address, suffix) = literal.split_once(']').ok_or(UpgradeError::Malformed)?;
        address
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| UpgradeError::Malformed)?;
        return host_port(suffix);
    }
    let (host, port) = value.split_once(':').map_or((value, ""), |(host, _)| {
        (host, value.get(host.len()..).unwrap_or_default())
    });
    host_port(port)?;
    if host.is_empty() || host.len() > 253 {
        return Err(UpgradeError::Malformed);
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.split('.').any(|label| !host_label(label)) {
        return Err(UpgradeError::Malformed);
    }
    Ok(())
}

fn host_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .as_bytes()
            .last()
            .is_some_and(u8::is_ascii_alphanumeric)
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn host_port(suffix: &str) -> Result<(), UpgradeError> {
    if suffix.is_empty() {
        return Ok(());
    }
    let port = suffix.strip_prefix(':').ok_or(UpgradeError::Malformed)?;
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(UpgradeError::Malformed);
    }
    port.parse::<u16>().map_err(|_| UpgradeError::Malformed)?;
    Ok(())
}

fn decode_key(value: &[u8]) -> Result<&[u8; 24], UpgradeError> {
    let key: &[u8; 24] = value.try_into().map_err(|_| UpgradeError::Malformed)?;
    let mut decoded = [0_u8; 16];
    if STANDARD
        .decode_slice(key, &mut decoded)
        .map_err(|_| UpgradeError::Malformed)?
        != 16
    {
        return Err(UpgradeError::Malformed);
    }
    Ok(key)
}

fn reject_http_authority(name: &[u8]) -> Result<(), UpgradeError> {
    if [
        b"cookie".as_slice(),
        b"authorization",
        b"proxy-authorization",
        b"transfer-encoding",
    ]
    .iter()
    .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return Err(UpgradeError::Malformed);
    }
    Ok(())
}

fn header_field(line: &[u8]) -> Result<(&[u8], &[u8]), UpgradeError> {
    let colon = line
        .iter()
        .position(|byte| *byte == b':')
        .ok_or(UpgradeError::Malformed)?;
    let name = line.get(..colon).ok_or(UpgradeError::Malformed)?;
    if name.is_empty() || !name.iter().copied().all(token_byte) {
        return Err(UpgradeError::Malformed);
    }
    let value = trim(line.get(colon + 1..).ok_or(UpgradeError::Malformed)?);
    if value
        .iter()
        .any(|byte| (*byte < 0x20 && *byte != b'\t') || *byte == 0x7f)
    {
        return Err(UpgradeError::Malformed);
    }
    Ok((name, value))
}

fn token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn trim(mut bytes: &[u8]) -> &[u8] {
    while let Some((b' ' | b'\t', rest)) = bytes.split_first() {
        bytes = rest;
    }
    while let Some((b' ' | b'\t', rest)) = bytes.split_last() {
        bytes = rest;
    }
    bytes
}

fn tokens(bytes: &[u8]) -> Result<impl Iterator<Item = &[u8]>, UpgradeError> {
    if bytes
        .split(|byte| *byte == b',')
        .map(trim)
        .any(|token| token.is_empty() || !token.iter().copied().all(token_byte))
    {
        return Err(UpgradeError::Malformed);
    }
    Ok(bytes.split(|byte| *byte == b',').map(trim))
}

/// The answer to a good request. `digest` is the SHA-1 value that RFC 6455 makes from the key.
#[must_use]
pub fn upgrade_response(digest: &[u8; 20], protocol: WebSocketSubprotocol) -> String {
    let accept = STANDARD.encode(digest);
    let protocol = match protocol {
        WebSocketSubprotocol::TextIrcv3 => "text.ircv3.net",
        WebSocketSubprotocol::BinaryIrcv3 => "binary.ircv3.net",
    };
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {protocol}\r\n\r\n"
    )
}

impl std::fmt::Display for UpgradeError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("the request for a WebSocket is refused")
    }
}

impl std::error::Error for UpgradeError {}
