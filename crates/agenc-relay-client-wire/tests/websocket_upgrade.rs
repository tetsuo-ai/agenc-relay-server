//! The request with which a client asks for a WebSocket, and the answers.

#![forbid(unsafe_code)]

use agenc_relay_client_wire::WebSocketSubprotocol;
use agenc_relay_client_wire::websocket_transport::{UpgradeError, parse_upgrade, upgrade_response};

const LINE: &str = "GET /arc HTTP/1.1";
/// The key is the example of RFC 6455.
const FIELDS: [&str; 7] = [
    "Host: chat.example",
    "Upgrade: websocket",
    "Connection: keep-alive, Upgrade",
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
    "Sec-WebSocket-Version: 13",
    "Sec-WebSocket-Protocol: text.ircv3.net",
    "Origin: https://chat.example",
];

fn request(line: &str, fields: &[&str]) -> String {
    let mut request = format!("{line}\r\n");
    for field in fields {
        request.push_str(field);
        request.push_str("\r\n");
    }
    request + "\r\n"
}

/// A good request with one field more.
fn with(field: &str) -> String {
    request(LINE, &[&FIELDS[..], &[field]].concat())
}

/// A good request in which `field` takes the place of the field with the same name.
fn with_other(field: &str) -> String {
    let name = field.split_once(':').map(|(name, _)| name);
    let fields = FIELDS.map(|old| {
        let is_other = old.split_once(':').map(|(name, _)| name) == name;
        if is_other { field } else { old }
    });
    request(LINE, &fields)
}

fn refusal(request: &str) -> Option<UpgradeError> {
    parse_upgrade(request.as_bytes()).err()
}

fn is_taken(request: &str) -> bool {
    matches!(parse_upgrade(request.as_bytes()), Ok(Some(_)))
}

#[test]
fn a_request_can_come_byte_by_byte() -> Result<(), UpgradeError> {
    let whole = request(LINE, &FIELDS);
    for end in 0..whole.len() {
        let part = whole.as_bytes().get(..end).unwrap_or_default();
        assert!(parse_upgrade(part)?.is_none(), "{end}");
    }
    let read = parse_upgrade(whole.as_bytes())?;
    let said = read.map(|read| (*read.key(), read.origin().map(str::to_owned)));
    let origin = "https://chat.example".to_owned();
    assert_eq!(said, Some((*b"dGhlIHNhbXBsZSBub25jZQ==", Some(origin))));
    Ok(())
}

#[test]
fn the_first_subprotocol_that_the_relay_knows_is_taken() -> Result<(), UpgradeError> {
    for (offer, taken) in [
        ("text.ircv3.net", WebSocketSubprotocol::TextIrcv3),
        (
            "other, binary.ircv3.net, text.ircv3.net",
            WebSocketSubprotocol::BinaryIrcv3,
        ),
    ] {
        let request = with_other(&format!("Sec-WebSocket-Protocol: {offer}"));
        let read = parse_upgrade(request.as_bytes())?;
        assert_eq!(read.map(|read| read.subprotocol()), Some(taken), "{offer}");
    }
    let unknown = refusal(&with_other("Sec-WebSocket-Protocol: other"));
    assert_eq!(unknown, Some(UpgradeError::Malformed));
    Ok(())
}

#[test]
fn a_request_needs_all_its_fields_except_the_origin() {
    for (index, missing) in FIELDS.iter().enumerate() {
        let mut fields = FIELDS.to_vec();
        fields.remove(index);
        let expected = match missing.split_once(':') {
            Some(("Origin", _)) => None,
            Some(("Sec-WebSocket-Version", _)) => Some(UpgradeError::Version),
            _ => Some(UpgradeError::Malformed),
        };
        assert_eq!(refusal(&request(LINE, &fields)), expected, "{missing}");
    }
}

#[test]
fn a_request_with_a_repeated_field_a_body_or_a_login_is_refused() {
    for field in [
        "Host: other.example",
        "Origin: https://other.example",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        "Sec-WebSocket-Version: 13",
        "Content-Length: 1",
        "Content-Length: 0\r\nContent-Length: 0",
        "Transfer-Encoding: chunked",
        "Cookie: session=x",
        "Authorization: Basic x",
        "Proxy-Authorization: Basic x",
    ] {
        assert_eq!(
            refusal(&with(field)),
            Some(UpgradeError::Malformed),
            "{field}"
        );
    }
    let early = request(LINE, &FIELDS) + "x";
    assert_eq!(refusal(&early), Some(UpgradeError::Malformed));
}

#[test]
fn other_fields_change_nothing() {
    for field in [
        "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits",
        "Content-Length: 0",
        "X-Note:\ta\tb  ",
        "X:",
    ] {
        assert!(is_taken(&with(field)), "{field}");
    }
}

#[test]
fn a_field_with_a_wrong_form_is_refused() {
    for field in [
        " folded",
        "no colon",
        ": value",
        "Na me: value",
        "X-Note: a\u{1}b",
        "X-Note: a\u{7f}b",
        "Connection: upgrade,,",
        "Connection: up@grade",
    ] {
        assert_eq!(
            refusal(&with(field)),
            Some(UpgradeError::Malformed),
            "{field:?}"
        );
    }
    let only_line_feeds = request(LINE, &FIELDS).replace("\r\n", "\n");
    assert_eq!(refusal(&only_line_feeds), Some(UpgradeError::Malformed));
    for key in [
        "dGhlIHNhbXBsZSBub25jZQ__",
        "AAAAAAAAAAAAAAAAAAAAAAAA",
        "AAAA",
    ] {
        let request = with_other(&format!("Sec-WebSocket-Key: {key}"));
        assert_eq!(refusal(&request), Some(UpgradeError::Malformed), "{key}");
    }
}

#[test]
fn a_host_is_a_name_or_an_address_with_or_without_a_port() {
    let longest = format!("{}.example", "a".repeat(63));
    let longest_name = "a.".repeat(126) + "a";
    for host in [
        "chat.example",
        "chat.example.",
        "chat.example:443",
        "127.0.0.1:443",
        "[::1]:443",
        &longest,
        &longest_name,
    ] {
        assert!(is_taken(&with_other(&format!("Host: {host}"))), "{host}");
    }
    let long_name = "a.".repeat(127);
    let long_label = format!("{}.example", "a".repeat(64));
    for host in [
        "",
        ":80",
        "user@chat.example",
        "chat.example/path",
        "chat.example:",
        "chat.example:65536",
        "chat.example:+443",
        "::1",
        "[no-ipv6]",
        "-bad.example",
        "chat..example",
        &long_name,
        &long_label,
    ] {
        let request = with_other(&format!("Host: {host}"));
        assert_eq!(refusal(&request), Some(UpgradeError::Malformed), "{host}");
    }
}

#[test]
fn the_request_line_has_the_method_the_path_and_the_version() {
    for (line, expected) in [
        ("POST /arc HTTP/1.1", UpgradeError::Method),
        ("GET /other HTTP/1.1", UpgradeError::Endpoint),
        ("GET /arc?x=1 HTTP/1.1", UpgradeError::Endpoint),
        ("GET /arc HTTP/1.0", UpgradeError::Malformed),
        ("GET /arc HTTP/1.1 x", UpgradeError::Malformed),
        ("GET /arc", UpgradeError::Malformed),
    ] {
        assert_eq!(refusal(&request(line, &FIELDS)), Some(expected), "{line}");
    }
    let other = refusal(&with_other("Sec-WebSocket-Version: 12"));
    assert_eq!(other, Some(UpgradeError::Version));
}

#[test]
fn a_request_has_limits_also_before_a_line_ends() {
    let line = |length: usize| format!("GET /{} HTTP/1.1", "a".repeat(length - 14));
    assert_eq!(
        refusal(&(line(2_048) + "\r\n")),
        Some(UpgradeError::Endpoint)
    );
    for long in [line(2_049) + "\r\n", line(2_050)] {
        assert_eq!(refusal(&long), Some(UpgradeError::RequestLine));
    }
    let field = format!("X:{}", "a".repeat(4_094));
    assert!(is_taken(&with(&field)));
    let too_long = format!("{LINE}\r\n{field}a");
    for request in [
        with(&format!("{field}a")),
        format!("{too_long}\r"),
        too_long + "aa",
    ] {
        assert_eq!(refusal(&request), Some(UpgradeError::Headers));
    }
    let others = |count: usize| ["X: a"].repeat(count).join("\r\n");
    assert!(is_taken(&with(&others(64 - FIELDS.len()))));
    let too_many = with(&others(65 - FIELDS.len()));
    assert_eq!(refusal(&too_many), Some(UpgradeError::Headers));
    // This counts all bytes behind the request line and its end.
    let filled_up = |bytes: usize| {
        let fields = [field.as_str(), &field, &field, "X:"].join("\r\n");
        let missing = LINE.len() + 2 + bytes - with(&fields).len();
        with(&(fields + &"a".repeat(missing)))
    };
    assert!(is_taken(&filled_up(16_384)));
    assert_eq!(refusal(&filled_up(16_385)), Some(UpgradeError::Headers));
}

#[test]
fn each_refusal_has_its_status_and_no_body() {
    for (error, status) in [
        (UpgradeError::Malformed, "400"),
        (UpgradeError::Origin, "403"),
        (UpgradeError::Endpoint, "404"),
        (UpgradeError::Method, "405"),
        (UpgradeError::Timeout, "408"),
        (UpgradeError::RequestLine, "414"),
        (UpgradeError::Version, "426"),
        (UpgradeError::Headers, "431"),
    ] {
        let answer = String::from_utf8_lossy(error.response());
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status} ")),
            "{answer}"
        );
        assert!(answer.ends_with("\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"));
    }
}

#[test]
fn the_answer_has_the_accept_value_and_the_subprotocol() {
    let digest = [
        0xb3, 0x7a, 0x4f, 0x2c, 0xc0, 0x62, 0x4f, 0x16, 0x90, 0xf6, 0x46, 0x06, 0xcf, 0x38, 0x59,
        0x45, 0xb2, 0xbe, 0xc4, 0xea,
    ];
    for (subprotocol, name) in [
        (WebSocketSubprotocol::TextIrcv3, "text.ircv3.net"),
        (WebSocketSubprotocol::BinaryIrcv3, "binary.ircv3.net"),
    ] {
        let expected = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\
             Sec-WebSocket-Protocol: {name}\r\n\r\n"
        );
        assert_eq!(upgrade_response(&digest, subprotocol), expected);
    }
}
