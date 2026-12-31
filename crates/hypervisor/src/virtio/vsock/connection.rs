use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;

use super::packet::{
    CREDIT_REQUEST, CREDIT_UPDATE, DATA, Header, NO_MORE_RECEIVE, NO_MORE_SEND, REQUEST, RESET,
    RESPONSE, SHUTDOWN,
};

const WINDOW: u32 = 256 * 1024;
const MAX_GREETING: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Greeting,
    Requested,
    Open,
    Closed,
}

pub(crate) struct Connection {
    pub stream: UnixStream,
    phase: Phase,
    greeting: Vec<u8>,
    guest_port: u32,
    host_port: u32,
    outbox: VecDeque<u8>,
    consumed: u32,
    announced: u32,
    sent: u32,
    peer_window: u32,
    peer_consumed: u32,
    host_done: bool,
    guest_done: bool,
}

impl Connection {
    pub(crate) fn new(stream: UnixStream, host_port: u32) -> Self {
        Self {
            stream,
            phase: Phase::Greeting,
            greeting: Vec::new(),
            guest_port: 0,
            host_port,
            outbox: VecDeque::new(),
            consumed: 0,
            announced: 0,
            sent: 0,
            peer_window: 0,
            peer_consumed: 0,
            host_done: false,
            guest_done: false,
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.phase == Phase::Closed
    }

    pub(crate) fn is_greeting(&self) -> bool {
        self.phase == Phase::Greeting
    }

    pub(crate) fn wants_write(&self) -> bool {
        !self.outbox.is_empty()
    }

    pub(crate) fn credit(&self) -> usize {
        if self.phase != Phase::Open || self.host_done {
            return 0;
        }
        let in_flight = self.sent.wrapping_sub(self.peer_consumed);
        self.peer_window.saturating_sub(in_flight) as usize
    }

    pub(crate) fn header(&self, operation: u16) -> Header {
        Header {
            source_port: self.host_port,
            target_port: self.guest_port,
            operation,
            window: WINDOW,
            consumed: self.consumed,
            ..Header::default()
        }
    }

    pub(crate) fn greet(&mut self) -> Option<Header> {
        let mut byte = [0u8; 1];
        loop {
            match self.stream.read(&mut byte) {
                Ok(1) if byte == [b'\n'] => break,
                Ok(1) if self.greeting.len() < MAX_GREETING => self.greeting.push(byte[0]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => return None,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                _ => {
                    self.phase = Phase::Closed;
                    return None;
                }
            }
        }
        let port = std::str::from_utf8(&self.greeting)
            .ok()
            .and_then(|line| line.strip_prefix("CONNECT "))
            .and_then(|port| port.parse().ok());
        let Some(port) = port else {
            self.phase = Phase::Closed;
            return None;
        };
        self.guest_port = port;
        self.phase = Phase::Requested;
        Some(self.header(REQUEST))
    }

    pub(crate) fn receive(&mut self, header: &Header, payload: &[u8]) -> Option<Header> {
        if header.source_port != self.guest_port {
            return Some(self.reset());
        }
        self.peer_window = header.window;
        self.peer_consumed = header.consumed;
        match (header.operation, self.phase) {
            (RESPONSE, Phase::Requested) => {
                self.phase = Phase::Open;
                self.outbox
                    .extend(format!("OK {}\n", self.host_port).into_bytes());
                self.consumed = self.consumed.wrapping_sub(self.outbox.len() as u32);
                self.announced = self.consumed;
                self.flush()
            }
            (RESET, _) => {
                self.flush();
                self.phase = Phase::Closed;
                None
            }
            (DATA, Phase::Open) if !self.guest_done => {
                if self.outbox.len() + payload.len() > WINDOW as usize {
                    return Some(self.reset());
                }
                self.outbox.extend(payload);
                self.flush()
            }
            (SHUTDOWN, Phase::Open) => {
                self.guest_done |= header.flags & NO_MORE_SEND != 0;
                self.host_done |= header.flags & NO_MORE_RECEIVE != 0;
                self.flush()
            }
            (CREDIT_REQUEST, Phase::Open) => Some(self.header(CREDIT_UPDATE)),
            (CREDIT_UPDATE, Phase::Open) => None,
            _ => Some(self.reset()),
        }
    }

    pub(crate) fn flush(&mut self) -> Option<Header> {
        while !self.outbox.is_empty() {
            let (front, _) = self.outbox.as_slices();
            match self.stream.write(front) {
                Ok(0) => return Some(self.reset()),
                Ok(written) => {
                    self.outbox.drain(..written);
                    self.consumed = self.consumed.wrapping_add(written as u32);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Some(self.reset()),
            }
        }
        if self.outbox.is_empty() && self.guest_done {
            let _ = self.stream.shutdown(std::net::Shutdown::Write);
            if self.host_done {
                return Some(self.reset());
            }
        }
        if self.consumed.wrapping_sub(self.announced) >= WINDOW / 4 {
            self.announced = self.consumed;
            return Some(self.header(CREDIT_UPDATE));
        }
        None
    }

    pub(crate) fn take(&mut self, buffer: &mut [u8]) -> Option<(Header, usize)> {
        let limit = buffer.len().min(self.credit());
        loop {
            match self.stream.read(&mut buffer[..limit]) {
                Ok(0) => {
                    self.host_done = true;
                    let header = if self.guest_done && self.outbox.is_empty() {
                        self.reset()
                    } else {
                        Header {
                            flags: NO_MORE_SEND,
                            ..self.header(SHUTDOWN)
                        }
                    };
                    return Some((header, 0));
                }
                Ok(count) => {
                    self.sent = self.sent.wrapping_add(count as u32);
                    self.announced = self.consumed;
                    let header = Header {
                        length: count as u32,
                        ..self.header(DATA)
                    };
                    return Some((header, count));
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => return None,
                Err(_) => return Some((self.reset(), 0)),
            }
        }
    }

    pub(crate) fn can_hang_up(&self) -> bool {
        self.host_done
    }

    pub(crate) fn hang_up(&mut self) -> Option<Header> {
        (self.host_done && !self.is_closed()).then(|| self.reset())
    }

    fn reset(&mut self) -> Header {
        self.phase = Phase::Closed;
        self.header(RESET)
    }
}
