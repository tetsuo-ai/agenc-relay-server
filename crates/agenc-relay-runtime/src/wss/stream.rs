//! The lines of a client in the frames of a WebSocket.

use std::future::Future as _;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use agenc_relay_client_wire::websocket_transport::{
    ClientFrameHeader, client_header_bytes, decode_client_header, server_frame_header,
};
use agenc_relay_client_wire::{
    MAX_WEBSOCKET_MESSAGE_BYTES, WebSocketClose, WebSocketEvent, WebSocketOpcode,
    WebSocketSubprotocol, WebSocketWire,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use zeroize::{Zeroize as _, Zeroizing};

use crate::RuntimeError;
use crate::budget::{MemoryBudget, MemoryPermit, allocation_charge};
use crate::tls::WRITE_STALL_BUDGET;

const RAW_FRAME_BYTES: usize = MAX_WEBSOCKET_MESSAGE_BYTES + 14;
const OUTPUT_FRAME_BYTES: usize = MAX_WEBSOCKET_MESSAGE_BYTES + 4;

/// What a stream needs for its messages. It is charged before the relay agrees to the upgrade.
pub(crate) struct WssBuffers {
    wire: WebSocketWire,
    opcode: WebSocketOpcode,
    raw: Vec<u8>,
    output: Vec<u8>,
    memory: MemoryPermit,
}

impl WssBuffers {
    pub(crate) fn reserve(
        protocol: WebSocketSubprotocol,
        budget: &MemoryBudget,
    ) -> Result<Self, RuntimeError> {
        let allocations = [
            RAW_FRAME_BYTES,
            OUTPUT_FRAME_BYTES,
            // The message whose parts arrive, and the line that the reader has not taken yet.
            MAX_WEBSOCKET_MESSAGE_BYTES,
            MAX_WEBSOCKET_MESSAGE_BYTES,
            // The payload of a control frame.
            125,
            size_of::<Sleep>(),
        ];
        let memory = budget.try_acquire(allocations.map(allocation_charge).iter().sum())?;
        let mut raw = Vec::new();
        raw.try_reserve_exact(RAW_FRAME_BYTES)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        raw.resize(RAW_FRAME_BYTES, 0);
        let mut output = Vec::new();
        output
            .try_reserve_exact(OUTPUT_FRAME_BYTES)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        output.resize(OUTPUT_FRAME_BYTES, 0);
        Ok(Self {
            wire: WebSocketWire::new(protocol).map_err(|_| RuntimeError::MemoryExhausted)?,
            opcode: protocol.opcode(),
            raw,
            output,
            memory,
        })
    }
}

/// A stream whose reader gets each message of the client as a line with a line end, and whose
/// writer writes one line at a time, which becomes a message.
///
/// The answers to pings and the last frame are also sent while somebody only reads. So whoever
/// reads and whoever writes have to be in one task, and nothing can come into the middle of a
/// frame.
pub(crate) struct WssStream<T> {
    inner: T,
    wire: WebSocketWire,
    opcode: WebSocketOpcode,
    /// The frame that is arriving. Nothing after it is read before it is complete.
    raw: Vec<u8>,
    filled: usize,
    header: Option<ClientFrameHeader>,
    /// The line that the reader takes, and how much of it he has.
    message: Option<Zeroizing<String>>,
    message_offset: usize,
    /// The frame with a line, and how much of it is sent.
    output: Vec<u8>,
    output_len: usize,
    output_offset: usize,
    /// The control frame that follows it, and how much of that is sent.
    control: [u8; 127],
    control_len: usize,
    control_offset: usize,
    control_timer: Pin<Box<Sleep>>,
    closing: bool,
    /// The relay has ended its side. Whatever still comes is read and dropped.
    has_ended: bool,
    /// What the client has done wrong, if the relay closes the stream for that.
    fault: Option<WebSocketClose>,
    /// The last field, because the memory has to be free before its reservation is.
    _memory: MemoryPermit,
}

impl<T> WssStream<T> {
    pub(crate) fn new(inner: T, buffers: WssBuffers) -> Self {
        Self {
            inner,
            wire: buffers.wire,
            opcode: buffers.opcode,
            raw: buffers.raw,
            filled: 0,
            header: None,
            message: None,
            message_offset: 0,
            output: buffers.output,
            output_len: 0,
            output_offset: 0,
            control: [0; 127],
            control_len: 0,
            control_offset: 0,
            control_timer: Box::pin(tokio::time::sleep(WRITE_STALL_BUDGET)),
            closing: false,
            has_ended: false,
            fault: None,
            _memory: buffers.memory,
        }
    }

    /// Puts a control frame behind the frame that is being sent.
    fn control(&mut self, opcode: WebSocketOpcode, payload: &[u8]) -> io::Result<()> {
        let (header, count) = server_frame_header(opcode, payload.len()).ok_or_else(invalid)?;
        let end = count.checked_add(payload.len()).ok_or_else(invalid)?;
        self.control
            .get_mut(..count)
            .ok_or_else(invalid)?
            .copy_from_slice(header.get(..count).ok_or_else(invalid)?);
        self.control
            .get_mut(count..end)
            .ok_or_else(invalid)?
            .copy_from_slice(payload);
        self.control_len = end;
        self.control_offset = 0;
        self.control_timer
            .as_mut()
            .reset(Instant::now() + WRITE_STALL_BUDGET);
        Ok(())
    }

    fn close(&mut self, code: u16) -> io::Result<()> {
        self.closing = true;
        self.control(WebSocketOpcode::Close, &code.to_be_bytes())
    }

    /// Closes the stream after a fault. The errors that follow the last frame tell of it.
    fn refuse(&mut self, fault: WebSocketClose) -> io::Result<()> {
        self.fault = Some(fault);
        self.close(fault.code())
    }

    fn event(&mut self, event: WebSocketEvent) -> io::Result<()> {
        match event {
            WebSocketEvent::Message(line) => {
                self.message = Some(line);
                self.message_offset = 0;
            }
            WebSocketEvent::Ping(payload) => self.control(WebSocketOpcode::Pong, &payload)?,
            WebSocketEvent::Pong => {}
            WebSocketEvent::Close(payload) => {
                self.closing = true;
                self.control(WebSocketOpcode::Close, &payload)?;
            }
        }
        Ok(())
    }

    /// Gives the reader as much of the line as fits. Says whether there is a line.
    fn emit(&mut self, destination: &mut ReadBuf<'_>) -> io::Result<bool> {
        let Some(message) = self.message.as_ref() else {
            return Ok(false);
        };
        let bytes = message.as_bytes();
        if self.message_offset < bytes.len() {
            let count = destination
                .remaining()
                .min(bytes.len() - self.message_offset);
            destination.put_slice(
                bytes
                    .get(self.message_offset..self.message_offset + count)
                    .ok_or_else(invalid)?,
            );
            self.message_offset += count;
        }
        while destination.remaining() > 0 && self.message_offset < bytes.len() + 2 {
            let byte = if self.message_offset == bytes.len() {
                b'\r'
            } else {
                b'\n'
            };
            destination.put_slice(&[byte]);
            self.message_offset += 1;
        }
        if self.message_offset == bytes.len() + 2 {
            self.message = None;
        }
        Ok(true)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> WssStream<T> {
    /// Reads on in the header, or in the payload once the header is known. Says whether there was
    /// anything.
    fn receive_bytes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let target = self.header.map_or_else(
            || client_header_bytes(self.raw.get(..self.filled).unwrap_or_default()),
            ClientFrameHeader::frame_bytes,
        );
        let mut received = ReadBuf::new(self.raw.get_mut(self.filled..target).ok_or_else(invalid)?);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut received))?;
        let count = received.filled().len();
        self.filled += count;
        Poll::Ready(Ok(count > 0))
    }

    /// Reads some bytes and drops them. Says whether there were any.
    fn drop_bytes(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        let mut dropped = ReadBuf::new(&mut self.raw);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut dropped))?;
        Poll::Ready(Ok(!dropped.filled().is_empty()))
    }

    /// Takes the frame as soon as it is complete.
    fn decode_frame(&mut self) -> io::Result<()> {
        let received = self.raw.get_mut(..self.filled).ok_or_else(invalid)?;
        if self.header.is_none() {
            match decode_client_header(received) {
                Ok(header) => self.header = header,
                Err(fault) => return self.refuse(fault),
            }
        }
        let frame = self.header.and_then(|header| header.frame(received));
        let Some(frame) = frame else {
            return Ok(());
        };
        let event = self.wire.accept(frame);
        received.zeroize();
        self.filled = 0;
        self.header = None;
        match event {
            Ok(Some(event)) => self.event(event),
            Ok(None) => Ok(()),
            Err(fault) => self.refuse(fault),
        }
    }

    /// Sends what is there, the line before the control frame. A client has to take a control frame
    /// within the time that it has for a line.
    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.control_len > 0 && self.control_timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        while self.output_offset < self.output_len {
            let written = ready!(
                Pin::new(&mut self.inner).poll_write(
                    cx,
                    self.output
                        .get(self.output_offset..self.output_len)
                        .ok_or_else(invalid)?
                )
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.output_offset += written;
        }
        self.output_len = 0;
        self.output_offset = 0;
        while self.control_offset < self.control_len {
            let written = ready!(
                Pin::new(&mut self.inner).poll_write(
                    cx,
                    self.control
                        .get(self.control_offset..self.control_len)
                        .ok_or_else(invalid)?
                )
            )?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.control_offset += written;
        }
        if self.control_len > 0 {
            ready!(Pin::new(&mut self.inner).poll_flush(cx))?;
            self.control.zeroize();
            self.control_len = 0;
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for WssStream<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        destination: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A client with nothing but empty frames must not keep the thread.
        for _ in 0..64 {
            if this.has_ended {
                if ready!(this.drop_bytes(cx))? {
                    continue;
                }
                return Poll::Ready(Ok(()));
            }
            if this.control_len > 0 {
                ready!(this.drain(cx))?;
            }
            if this.closing {
                return Poll::Ready(
                    this.fault
                        .map_or(Ok(()), |fault| Err(io::Error::other(fault))),
                );
            }
            if this.emit(destination)? {
                return Poll::Ready(Ok(()));
            }
            if !ready!(this.receive_bytes(cx))? {
                return Poll::Ready(Ok(()));
            }
            this.decode_frame()?;
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WssStream<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        if this.closing {
            let error = this.fault.map(io::Error::other);
            return Poll::Ready(Err(error.unwrap_or(io::ErrorKind::BrokenPipe.into())));
        }
        let Some(payload) = bytes.strip_suffix(b"\r\n") else {
            return Poll::Ready(Err(invalid()));
        };
        let (header, count) =
            server_frame_header(this.opcode, payload.len()).ok_or_else(invalid)?;
        let end = count + payload.len();
        this.output
            .get_mut(..count)
            .ok_or_else(invalid)?
            .copy_from_slice(header.get(..count).ok_or_else(invalid)?);
        this.output
            .get_mut(count..end)
            .ok_or_else(invalid)?
            .copy_from_slice(payload);
        this.output_len = end;
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // A frame that has begun is finished before the last one.
        ready!(this.drain(cx))?;
        if !this.closing {
            this.close(1000)?;
            ready!(this.drain(cx))?;
        }
        ready!(Pin::new(&mut this.inner).poll_shutdown(cx))?;
        this.has_ended = true;
        Poll::Ready(Ok(()))
    }
}

impl<T> Drop for WssStream<T> {
    fn drop(&mut self) {
        self.raw.zeroize();
        self.output.zeroize();
        self.control.zeroize();
    }
}

fn invalid() -> io::Error {
    io::Error::from(io::ErrorKind::InvalidData)
}

#[cfg(test)]
mod tests;
