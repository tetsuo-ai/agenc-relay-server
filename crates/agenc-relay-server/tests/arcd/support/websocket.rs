//! A minimal WebSocket client, written against the protocol and not against
//! the daemon's own codec.

use std::io;
use std::io::{Read as _, Write as _};

use super::{ClientTransport, TestResult, TlsClient, failure};

/// The largest frame payload the server may send.
const MAX_PAYLOAD_BYTES: usize = 8_701;
pub(crate) struct WebSocketClient {
    stream: TlsClient,
    opcode: u8,
    pending: Vec<u8>,
    received: io::Cursor<Vec<u8>>,
}

impl WebSocketClient {
    pub(crate) fn upgrade(
        mut stream: TlsClient,
        host: &str,
        transport: ClientTransport,
    ) -> TestResult<Self> {
        let (protocol, opcode) = match transport {
            ClientTransport::TextWebSocket => ("text.ircv3.net", 1),
            ClientTransport::BinaryWebSocket => ("binary.ircv3.net", 2),
            ClientTransport::Tcp => {
                return Err(failure("WebSocket constructor requires its profile"));
            }
        };
        stream.write_all(format!("GET /arc HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {protocol}\r\nOrigin: https://chat.example\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n").as_bytes())?;
        stream.flush()?;
        let mut response = Vec::new();
        while !response.ends_with(b"\r\n\r\n") && response.len() < 1024 {
            let mut byte = [0];
            stream.read_exact(&mut byte)?;
            response.push(byte[0]);
        }
        let response = String::from_utf8(response)?;
        assert!(response.starts_with("HTTP/1.1 101 "), "{response}");
        assert!(response.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        assert!(response.contains(&format!("Sec-WebSocket-Protocol: {protocol}\r\n")));
        assert!(
            !response
                .to_ascii_lowercase()
                .contains("sec-websocket-extensions")
        );
        Ok(Self {
            stream,
            opcode,
            pending: Vec::new(),
            received: io::Cursor::new(Vec::new()),
        })
    }

    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut frame = vec![0x80 | opcode];
        if payload.len() < 126 {
            frame.push(0x80 | payload.len() as u8);
        } else {
            frame.push(0xfe);
            frame.extend_from_slice(
                &u16::try_from(payload.len())
                    .map_err(io::Error::other)?
                    .to_be_bytes(),
            );
        }
        let mask = [11, 22, 33, 44];
        frame.extend_from_slice(&mask);
        frame.extend(
            payload
                .iter()
                .zip(mask.iter().cycle())
                .map(|(byte, mask)| byte ^ mask),
        );
        self.stream.write_all(&frame)?;
        self.stream.flush()
    }
}

impl io::Write for WebSocketClient {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.pending.len().saturating_add(bytes.len()) > MAX_PAYLOAD_BYTES + 2 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.pending.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        let pending = std::mem::take(&mut self.pending);
        let payload = pending
            .strip_suffix(b"\r\n")
            .ok_or(io::ErrorKind::InvalidData)?;
        self.send_frame(self.opcode, payload)
    }
}

impl io::Read for WebSocketClient {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let count = self.received.read(bytes)?;
        if count > 0 {
            return Ok(count);
        }
        for _ in 0..64 {
            let mut header = [0; 2];
            self.stream.read_exact(&mut header)?;
            if header[0] & 0xf0 != 0x80 || header[1] & 0x80 != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let length = match header[1] {
                126 => {
                    let mut length = [0; 2];
                    self.stream.read_exact(&mut length)?;
                    usize::from(u16::from_be_bytes(length))
                }
                127 => return Err(io::ErrorKind::InvalidData.into()),
                length => usize::from(length),
            };
            if length > MAX_PAYLOAD_BYTES {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut payload = vec![0; length];
            self.stream.read_exact(&mut payload)?;
            match header[0] & 15 {
                8 => return Ok(0),
                9 => {
                    self.send_frame(10, &payload)?;
                    continue;
                }
                10 => continue,
                opcode if opcode == self.opcode => {}
                _ => return Err(io::ErrorKind::InvalidData.into()),
            }
            if std::str::from_utf8(&payload).is_err() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            payload.extend_from_slice(b"\r\n");
            self.received = io::Cursor::new(payload);
            return self.received.read(bytes);
        }
        Err(io::ErrorKind::InvalidData.into())
    }
}
