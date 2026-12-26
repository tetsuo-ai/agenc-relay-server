//! What the relay takes from a WebSocket, and why it closes one.

#![forbid(unsafe_code)]

use agenc_relay_client_wire::websocket_transport::{decode_client_header, server_frame_header};
use agenc_relay_client_wire::{
    MAX_CLIENT_TAG_DATA_BYTES, MAX_WEBSOCKET_MESSAGE_BYTES, WebSocketClose, WebSocketEvent,
    WebSocketOpcode, WebSocketSubprotocol, WebSocketWire,
};
use zeroize::Zeroizing;

type Frame<'a> = (bool, WebSocketOpcode, &'a [u8]);

const TEXT: WebSocketSubprotocol = WebSocketSubprotocol::TextIrcv3;
const BINARY: WebSocketSubprotocol = WebSocketSubprotocol::BinaryIrcv3;

/// What the relay hears in the frames of a client. The first wrong one ends the connection.
fn hear(
    subprotocol: WebSocketSubprotocol,
    frames: &[Frame<'_>],
) -> Result<Vec<WebSocketEvent>, WebSocketClose> {
    let mut wire = WebSocketWire::new(subprotocol)?;
    let mut events = Vec::new();
    for (number, frame) in (1_u8..).zip(frames) {
        events.extend(take(&mut wire, frame, [number, 2, 3, 4])?);
    }
    Ok(events)
}

/// Gives the relay the bytes of one frame.
fn take(
    wire: &mut WebSocketWire,
    (fin, opcode, payload): &Frame<'_>,
    mask: [u8; 4],
) -> Result<Option<WebSocketEvent>, WebSocketClose> {
    let kind = match opcode {
        WebSocketOpcode::Continuation => 0,
        WebSocketOpcode::Text => 1,
        WebSocketOpcode::Binary => 2,
        WebSocketOpcode::Close => 8,
        WebSocketOpcode::Ping => 9,
        WebSocketOpcode::Pong => 10,
    };
    let mut bytes = vec![u8::from(*fin) << 7 | kind];
    match u16::try_from(payload.len()).map_err(|_| WebSocketClose::Internal)? {
        length @ ..126 => bytes.push(0x80 | length.to_be_bytes()[1]),
        length => {
            bytes.push(0x80 | 126);
            bytes.extend(length.to_be_bytes());
        }
    }
    bytes.extend(mask);
    let mask = mask.iter().cycle();
    bytes.extend(payload.iter().zip(mask).map(|(byte, mask)| byte ^ mask));
    let header = decode_client_header(&bytes)?.ok_or(WebSocketClose::Internal)?;
    assert_eq!(header.frame_bytes(), bytes.len());
    wire.accept(header.frame(&bytes).ok_or(WebSocketClose::Internal)?)
}

fn message(line: &str) -> WebSocketEvent {
    WebSocketEvent::Message(Zeroizing::new(line.to_owned()))
}

#[test]
fn a_message_is_the_same_line_however_it_is_cut_into_frames() {
    let line = "NOTICE target :é";
    for subprotocol in [TEXT, BINARY] {
        let first = subprotocol.opcode();
        let next = WebSocketOpcode::Continuation;
        let whole = hear(subprotocol, &[(true, first, line.as_bytes())]);
        assert_eq!(whole, Ok(vec![message(line)]));
        for cut in 0..=line.len() {
            let (one, two) = line.as_bytes().split_at(cut);
            let parts = [(false, first, one), (false, next, b""), (true, next, two)];
            assert_eq!(hear(subprotocol, &parts), Ok(vec![message(line)]), "{cut}");
        }
    }
}

#[test]
fn a_control_frame_can_come_between_the_parts_of_a_message() {
    let events = hear(
        TEXT,
        &[
            (false, WebSocketOpcode::Text, b"PI"),
            (true, WebSocketOpcode::Ping, b"hi"),
            (true, WebSocketOpcode::Pong, b""),
            (true, WebSocketOpcode::Continuation, b"NG"),
        ],
    );
    let ping = WebSocketEvent::Ping(b"hi".to_vec());
    let expected = vec![ping, WebSocketEvent::Pong, message("PING")];
    assert_eq!(events, Ok(expected));
}

#[test]
fn a_frame_that_is_out_of_turn_closes_the_websocket() {
    let begun = (false, WebSocketOpcode::Text, &b"part"[..]);
    for (subprotocol, frames) in [
        (TEXT, vec![(true, WebSocketOpcode::Binary, &b"PING"[..])]),
        (BINARY, vec![(true, WebSocketOpcode::Text, b"PING")]),
        (TEXT, vec![(true, WebSocketOpcode::Continuation, b"PING")]),
        (TEXT, vec![begun, (true, WebSocketOpcode::Text, b"PING")]),
        (TEXT, vec![(false, WebSocketOpcode::Ping, b"")]),
    ] {
        assert_eq!(hear(subprotocol, &frames), Err(WebSocketClose::Protocol));
    }
    assert_eq!(WebSocketClose::Protocol.code(), 1002);
}

#[test]
fn a_message_has_no_line_end_and_no_nul() {
    for line in [&b"PING\r\n"[..], b"PING\r", b"PING\n", b"PI\0NG"] {
        let heard = hear(TEXT, &[(true, WebSocketOpcode::Text, line)]);
        assert_eq!(heard, Err(WebSocketClose::Protocol), "{line:?}");
    }
}

#[test]
fn a_message_that_is_not_utf_8_closes_the_websocket() {
    for subprotocol in [TEXT, BINARY] {
        let heard = hear(subprotocol, &[(true, subprotocol.opcode(), b"\xff")]);
        assert_eq!(heard, Err(WebSocketClose::InvalidUtf8));
    }
    assert_eq!(WebSocketClose::InvalidUtf8.code(), 1007);
}

#[test]
fn a_message_has_at_most_8701_bytes_and_4094_of_tags() {
    assert_eq!(MAX_WEBSOCKET_MESSAGE_BYTES, 8_701);
    assert_eq!(MAX_CLIENT_TAG_DATA_BYTES, 4_094);
    let line = "A".repeat(8_702);
    let tags = "a".repeat(4_095);
    let tagged = format!("@{} PING", tags.split_at(4_094).0);
    for longest in [line.split_at(8_701).0, &tagged] {
        let (one, two) = longest.as_bytes().split_at(4_000);
        let parts = [
            (false, WebSocketOpcode::Text, one),
            (true, WebSocketOpcode::Continuation, two),
        ];
        assert_eq!(hear(TEXT, &parts), Ok(vec![message(longest)]));
    }
    // A message without an end is refused as soon as it is too long.
    for (too_long, fin) in [
        (&line, true),
        (&line, false),
        (&format!("@{tags} PING"), true),
    ] {
        let (one, two) = too_long.as_bytes().split_at(4_000);
        let parts = [
            (false, WebSocketOpcode::Text, one),
            (fin, WebSocketOpcode::Continuation, two),
        ];
        assert_eq!(hear(TEXT, &parts), Err(WebSocketClose::TooLarge));
    }
    assert_eq!(WebSocketClose::TooLarge.code(), 1009);
}

#[test]
fn a_client_can_close_with_a_code_and_a_reason_of_123_bytes() {
    let longest = "r".repeat(123);
    for reason in ["", "bye", &longest] {
        for code in [1000_u16, 1003, 1007, 1014, 3000, 4999] {
            let payload = [&code.to_be_bytes(), reason.as_bytes()].concat();
            let heard = hear(TEXT, &[(true, WebSocketOpcode::Close, &payload)]);
            assert_eq!(heard, Ok(vec![WebSocketEvent::Close(payload)]), "{code}");
        }
    }
    let silent = hear(TEXT, &[(true, WebSocketOpcode::Close, b"")]);
    assert_eq!(silent, Ok(vec![WebSocketEvent::Close(Vec::new())]));

    let too_long = [&1000_u16.to_be_bytes(), "r".repeat(124).as_bytes()].concat();
    let mut wrong = vec![vec![3], too_long];
    for code in [
        0_u16,
        999,
        1004,
        1005,
        1006,
        1015,
        1016,
        2999,
        5000,
        u16::MAX,
    ] {
        wrong.push(code.to_be_bytes().to_vec());
    }
    for payload in wrong {
        let heard = hear(TEXT, &[(true, WebSocketOpcode::Close, &payload)]);
        assert_eq!(heard, Err(WebSocketClose::Protocol), "{payload:?}");
    }
    let no_text = hear(TEXT, &[(true, WebSocketOpcode::Close, b"\x03\xe8\xff")]);
    assert_eq!(no_text, Err(WebSocketClose::InvalidUtf8));
}

#[test]
fn nothing_comes_after_the_end() -> Result<(), WebSocketClose> {
    for (opcode, payload) in [
        (WebSocketOpcode::Close, &b""[..]),
        (WebSocketOpcode::Binary, b"PING"),
    ] {
        let mut wire = WebSocketWire::new(TEXT)?;
        let end = take(&mut wire, &(true, opcode, payload), [0; 4]);
        assert!(matches!(end, Err(_) | Ok(Some(WebSocketEvent::Close(_)))));
        let late = take(&mut wire, &(true, WebSocketOpcode::Text, b"PING"), [0; 4]);
        assert_eq!(late, Err(WebSocketClose::Protocol));
    }
    Ok(())
}

#[test]
fn a_frame_is_masked_and_uses_no_extension() {
    for (wrong, header) in [
        ("no mask", &[0x81, 0x00][..]),
        ("a reserved bit", &[0xc1, 0x80]),
        ("a reserved bit", &[0xa1, 0x80]),
        ("a reserved bit", &[0x91, 0x80]),
        ("an unknown kind", &[0x83, 0x80]),
        ("an unknown kind", &[0x8b, 0x80]),
        ("a ping in parts", &[0x09, 0x80]),
        ("a long ping", &[0x89, 0xfe]),
    ] {
        let read = decode_client_header(header);
        assert_eq!(read.err(), Some(WebSocketClose::Protocol), "{wrong}");
    }
}

#[test]
fn a_frame_gives_its_length_in_the_shortest_way() {
    for header in [
        &[0x81, 0xfe, 0, 125][..],
        &[0x81, 0xff, 0, 0, 0, 0, 0, 0, 0xff, 0xff],
        &[0x81, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let read = decode_client_header(header);
        assert_eq!(read.err(), Some(WebSocketClose::Protocol), "{header:?}");
    }
}

#[test]
fn a_frame_that_is_too_long_is_refused_before_its_payload_comes() {
    for header in [
        &[0x81, 0xfe, 0x21, 0xfe][..],
        &[0x81, 0xff, 0, 0, 0, 0, 0, 1, 0, 0],
    ] {
        let read = decode_client_header(header);
        assert_eq!(read.err(), Some(WebSocketClose::TooLarge), "{header:?}");
    }
}

#[test]
fn a_frame_can_come_byte_by_byte() -> Result<(), WebSocketClose> {
    for length in [0_usize, 1, 125, 126, 8_701] {
        let sent = server_frame_header(WebSocketOpcode::Text, length);
        let (header, count) = sent.ok_or(WebSocketClose::TooLarge)?;
        let mut client: Vec<u8> = header.into_iter().take(count).collect();
        if let Some(byte) = client.get_mut(1) {
            *byte |= 0x80;
        }
        for byte in [1, 2, 3, 4] {
            assert!(decode_client_header(&client)?.is_none(), "{client:?}");
            client.push(byte);
        }
        let header = decode_client_header(&client)?.ok_or(WebSocketClose::Internal)?;
        assert_eq!(header.frame_bytes(), client.len() + length);
        client.resize(header.frame_bytes(), b'x');
        assert!(header.frame(&client).is_some());
        let part = client.get(..client.len() - 1).unwrap_or_default();
        assert!(header.frame(part).is_none(), "{length}");
    }
    Ok(())
}

#[test]
fn the_relay_sends_no_frame_that_is_too_long() {
    for (opcode, longest) in [
        (WebSocketOpcode::Text, 8_701),
        (WebSocketOpcode::Binary, 8_701),
        (WebSocketOpcode::Ping, 125),
        (WebSocketOpcode::Pong, 125),
        (WebSocketOpcode::Close, 125),
    ] {
        assert!(server_frame_header(opcode, longest).is_some());
        assert_eq!(server_frame_header(opcode, longest + 1), None);
    }
    assert_eq!(server_frame_header(WebSocketOpcode::Continuation, 1), None);
}

#[test]
fn the_debug_text_of_an_event_does_not_have_what_the_client_says() -> Result<(), WebSocketClose> {
    let secret = b"PASS secret";
    for (fin, opcode) in [(true, WebSocketOpcode::Text), (true, WebSocketOpcode::Ping)] {
        for event in hear(TEXT, &[(fin, opcode, secret)])? {
            assert!(!format!("{event:?}").contains("secret"));
        }
    }
    Ok(())
}
