use std::collections::{BTreeMap, VecDeque};
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::io::Errno;
use rustix::net::{SocketFlags, accept_with};

use super::connection::Connection;
use super::frontend::Frontend;
use super::packet::{HEADER, HOST, Header, RESET};
use super::{GUEST_ADDRESS, RECEIVE, TRANSMIT};
use crate::Error;
use crate::memory::GuestMemory;
use crate::virtio::{Queue, Signal, Slot};

const MAX_CONNECTIONS: usize = 32;
const MAX_REPLIES: usize = 256;
const MAX_PAYLOAD: usize = 64 * 1024;
const FIRST_PORT: u32 = 1 << 30;
const FIRST_PORT_AFTER_RESTORE: u32 = FIRST_PORT + (1 << 20);

pub(crate) struct Service {
    listener: UnixListener,
    wakes: Vec<OwnedFd>,
    frontend: Option<Frontend>,
    memory: Arc<GuestMemory>,
    slot: Arc<Slot>,
    connections: BTreeMap<u32, Connection>,
    replies: VecDeque<Header>,
    next_port: u32,
    buffer: Vec<u8>,
}

impl Service {
    pub(crate) fn new(
        listener: UnixListener,
        wakes: Vec<OwnedFd>,
        memory: Arc<GuestMemory>,
        slot: Arc<Slot>,
    ) -> Self {
        Self {
            listener,
            wakes,
            frontend: None,
            memory,
            slot,
            connections: BTreeMap::new(),
            replies: VecDeque::new(),
            next_port: FIRST_PORT,
            buffer: vec![0; MAX_PAYLOAD],
        }
    }

    pub(crate) fn resumed(mut self) -> Result<Self, Error> {
        self.next_port = FIRST_PORT_AFTER_RESTORE;
        for wake in &self.wakes {
            wake.raise()?;
        }
        Ok(self)
    }

    pub(crate) fn run(mut self) -> Result<(), Error> {
        let mut starved = false;
        while let Some(ready) = self.wait(starved)? {
            starved = self.turn(&ready)?;
        }
        Ok(())
    }

    pub(crate) fn following(mut self, frontend: Frontend) -> Self {
        self.frontend = Some(frontend);
        self
    }

    fn wait(&mut self, starved: bool) -> Result<Option<Vec<(u32, PollFlags)>>, Error> {
        let mut fds = vec![PollFd::new(&self.listener, PollFlags::IN)];
        fds.extend(
            self.wakes
                .iter()
                .map(|wake| PollFd::new(wake, PollFlags::IN)),
        );
        if let Some(frontend) = &self.frontend {
            fds.push(PollFd::new(frontend.stream(), PollFlags::IN));
        }
        let fixed = fds.len();
        let mut ports = Vec::new();
        for (port, connection) in &self.connections {
            let mut interest = PollFlags::empty();
            let readable = connection.is_greeting() || (!starved && connection.credit() > 0);
            interest.set(PollFlags::IN, readable);
            interest.set(PollFlags::OUT, connection.wants_write());
            if !interest.is_empty() || connection.can_hang_up() {
                fds.push(PollFd::new(&connection.stream, interest));
                ports.push(*port);
            }
        }
        match poll(&mut fds, None) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
        for (wake, state) in self.wakes.iter().zip(&fds[1..]) {
            if !state.revents().is_empty() {
                rustix::io::read(wake, &mut [0u8; 8])?;
            }
        }
        let mut ready: Vec<_> = ports
            .into_iter()
            .zip(fds[fixed..].iter().map(PollFd::revents))
            .filter(|(_, events)| !events.is_empty())
            .collect();
        if !fds[0].revents().is_empty() {
            ready.push((0, PollFlags::IN));
        }
        let called = self.frontend.is_some() && !fds[fixed - 1].revents().is_empty();
        drop(fds);
        if let (true, Some(frontend)) = (called, &mut self.frontend)
            && !frontend.handle()?
        {
            return Ok(None);
        }
        Ok(Some(ready))
    }

    fn turn(&mut self, ready: &[(u32, PollFlags)]) -> Result<bool, Error> {
        let slot = Arc::clone(&self.slot);
        let mut transport = slot.lock();
        let running = transport.is_running();
        let mut used = false;
        if running {
            used |= self.exchange(&mut transport.queues)?;
        }
        for (port, events) in ready {
            if *port == 0 {
                self.accept()?;
            } else if let Some(connection) = self.connections.get_mut(port) {
                let mut reply = None;
                if connection.is_greeting() {
                    reply = connection.greet();
                } else if events.contains(PollFlags::OUT) {
                    reply = connection.flush();
                }
                if reply.is_none() && events.intersects(PollFlags::HUP | PollFlags::ERR) {
                    reply = connection.hang_up();
                }
                self.replies.extend(reply);
            }
        }
        let mut starved = false;
        if running {
            used |= self.exchange(&mut transport.queues)?;
            let queue = &mut transport.queues[RECEIVE];
            for (port, events) in ready {
                if events.intersects(PollFlags::IN | PollFlags::HUP) {
                    match self.forward(*port, queue)? {
                        Forwarded::Sent => used = true,
                        Forwarded::Nothing => {}
                        Forwarded::NoBuffer => starved = true,
                    }
                }
            }
        }
        if used {
            transport.interrupt()?;
        }
        self.connections
            .retain(|_, connection| !connection.is_closed());
        Ok(starved)
    }

    fn accept(&mut self) -> Result<(), Error> {
        let flags = SocketFlags::NONBLOCK | SocketFlags::CLOEXEC;
        match accept_with(&self.listener, flags) {
            Ok(stream) if self.connections.len() < MAX_CONNECTIONS => {
                let connection = Connection::new(UnixStream::from(stream), self.next_port);
                self.connections.insert(self.next_port, connection);
                self.next_port = self.next_port.wrapping_add(1).max(FIRST_PORT);
                Ok(())
            }
            Ok(_) | Err(Errno::AGAIN | Errno::INTR | Errno::CONNABORTED) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn exchange(&mut self, queues: &mut [Queue]) -> Result<bool, Error> {
        let mut used = false;
        loop {
            let drained = self.drain(&mut queues[TRANSMIT])?;
            let replied = self.reply(&mut queues[RECEIVE])?;
            if !drained && !replied {
                return Ok(used);
            }
            used = true;
        }
    }

    fn drain(&mut self, queue: &mut Queue) -> Result<bool, Error> {
        let mut used = false;
        while self.replies.len() < MAX_REPLIES {
            let Some(chain) = queue.pop(&self.memory)? else {
                break;
            };
            let bytes = chain.gather(&self.memory, HEADER + MAX_PAYLOAD)?;
            queue.finish(&self.memory, &chain, 0)?;
            used = true;
            let reply = self.receive(&bytes)?;
            self.replies.extend(reply);
        }
        Ok(used)
    }

    fn receive(&mut self, bytes: &[u8]) -> Result<Option<Header>, Error> {
        let header = Header::parse(bytes).ok_or(Error::Protocol("malformed vsock packet"))?;
        let payload = &bytes[HEADER..];
        if header.length as usize != payload.len() {
            return Err(Error::Protocol("vsock length does not match"));
        }
        if header.source != GUEST_ADDRESS || header.target != HOST {
            return Ok(None);
        }
        Ok(match self.connections.get_mut(&header.target_port) {
            Some(connection) if !connection.is_greeting() => connection.receive(&header, payload),
            _ if header.operation == RESET => None,
            _ => Some(Header {
                source_port: header.target_port,
                target_port: header.source_port,
                operation: RESET,
                ..Header::default()
            }),
        })
    }

    fn reply(&mut self, queue: &mut Queue) -> Result<bool, Error> {
        let mut used = false;
        while let Some(header) = self.replies.front() {
            let Some(chain) = queue.pop(&self.memory)? else {
                break;
            };
            let bytes = self.address(header.clone()).encode();
            chain.scatter(&self.memory, &bytes)?;
            queue.finish(&self.memory, &chain, bytes.len())?;
            self.replies.pop_front();
            used = true;
        }
        Ok(used)
    }

    fn forward(&mut self, port: u32, queue: &mut Queue) -> Result<Forwarded, Error> {
        let Some(connection) = self.connections.get_mut(&port) else {
            return Ok(Forwarded::Nothing);
        };
        if connection.credit() == 0 {
            return Ok(Forwarded::Nothing);
        }
        let Some(chain) = queue.pop(&self.memory)? else {
            return Ok(Forwarded::NoBuffer);
        };
        let room = chain.capacity().saturating_sub(HEADER).min(MAX_PAYLOAD);
        if room == 0 {
            return Err(Error::Protocol("vsock buffer is too small"));
        }
        let Some((header, count)) = connection.take(&mut self.buffer[..room]) else {
            queue.put_back();
            return Ok(Forwarded::Nothing);
        };
        let mut bytes = self.address(header).encode();
        bytes.extend(&self.buffer[..count]);
        chain.scatter(&self.memory, &bytes)?;
        queue.finish(&self.memory, &chain, bytes.len())?;
        Ok(Forwarded::Sent)
    }

    fn address(&self, header: Header) -> Header {
        Header {
            source: HOST,
            target: GUEST_ADDRESS,
            ..header
        }
    }
}

enum Forwarded {
    Sent,
    Nothing,
    NoBuffer,
}
