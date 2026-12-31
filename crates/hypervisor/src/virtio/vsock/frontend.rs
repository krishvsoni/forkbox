use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;

use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendFlags, recvmsg, send};

use super::{GUEST_ADDRESS, Service, Vsock};
use crate::Error;
use crate::memory::GuestMemory;
use crate::virtio::{Queue, Slot};

const GET_FEATURES: u32 = 1;
const SET_FEATURES: u32 = 2;
const SET_OWNER: u32 = 3;
const SET_MEMORY: u32 = 5;
const SET_QUEUE_SIZE: u32 = 8;
const SET_QUEUE_ADDRESS: u32 = 9;
const SET_QUEUE_BASE: u32 = 10;
const SET_QUEUE_KICK: u32 = 12;
const SET_QUEUE_CALL: u32 = 13;
const GET_PROTOCOL_FEATURES: u32 = 15;
const SET_PROTOCOL_FEATURES: u32 = 16;
const ENABLE_QUEUE: u32 = 18;
const GET_CONFIG: u32 = 24;

const VERSION: u32 = 1;
const REPLY: u32 = 1 << 2;
const MODERN: u64 = 1 << 32;
const HAS_PROTOCOL_FEATURES: u64 = 1 << 30;
const CONFIG_SUPPORT: u64 = 1 << 9;

const HEADER: usize = 12;
const MAX_PAYLOAD: usize = 512;
const CONFIG_HEADER: usize = 12;
const QUEUES: usize = 3;
const MAX_MEMORY: u64 = 64 << 30;

#[derive(Default)]
struct Ring {
    queue: Queue,
    kick: Option<OwnedFd>,
    call: Option<OwnedFd>,
}

pub(crate) struct Frontend {
    stream: UnixStream,
    memory: Option<GuestMemory>,
    rings: [Ring; QUEUES],
}

struct Message {
    kind: u32,
    payload: Vec<u8>,
    descriptor: Option<OwnedFd>,
}

pub fn serve_channel<E: From<Error>>(
    device: UnixListener,
    channel: UnixListener,
    lock_down: impl FnOnce() -> Result<(), E>,
) -> Result<(), E> {
    channel.set_nonblocking(true).map_err(Error::from)?;
    lock_down()?;
    serve(&device, channel).map_err(E::from)
}

fn serve(device: &UnixListener, channel: UnixListener) -> Result<(), Error> {
    let (stream, _) = device.accept()?;
    let mut frontend = Frontend {
        stream,
        memory: None,
        rings: Default::default(),
    };
    while !frontend.is_ready() {
        if !frontend.handle()? {
            return Ok(());
        }
    }
    let memory = frontend.memory.take().ok_or(INCOMPLETE)?;
    let mut queues = Vec::new();
    let mut kicks = Vec::new();
    let mut calls = Vec::new();
    for ring in &mut frontend.rings {
        queues.push(ring.queue.clone());
        kicks.push(ring.kick.take().ok_or(INCOMPLETE)?);
        calls.push(ring.call.take().ok_or(INCOMPLETE)?);
    }
    let slot = Slot::attached(Box::new(Vsock::without_wake()), queues, calls);
    Service::new(channel, kicks, Arc::new(memory), Arc::new(slot))
        .following(frontend)
        .run()
}

const INCOMPLETE: Error = Error::Protocol("channel device was not set up");

impl Frontend {
    pub(super) fn stream(&self) -> &UnixStream {
        &self.stream
    }

    fn is_ready(&self) -> bool {
        self.memory.is_some() && self.rings.iter().all(|ring| ring.queue.ready)
    }

    pub(super) fn handle(&mut self) -> Result<bool, Error> {
        let Some(message) = self.receive()? else {
            return Ok(false);
        };
        let body = message.payload.as_slice();
        match message.kind {
            SET_OWNER | SET_FEATURES | SET_PROTOCOL_FEATURES => {}
            GET_FEATURES => self.answer(
                GET_FEATURES,
                &(MODERN | HAS_PROTOCOL_FEATURES).to_le_bytes(),
            )?,
            GET_PROTOCOL_FEATURES => {
                self.answer(GET_PROTOCOL_FEATURES, &CONFIG_SUPPORT.to_le_bytes())?;
            }
            GET_CONFIG => self.answer_config(body)?,
            SET_MEMORY => {
                let file = message.descriptor.ok_or(MALFORMED)?;
                self.memory = Some(map(body, &file)?);
            }
            SET_QUEUE_SIZE => {
                let ring = self.ring(body)?;
                ring.queue.size = u16::try_from(word(body, 4)?).map_err(|_| MALFORMED)?;
                if !ring.queue.has_valid_size() {
                    return Err(MALFORMED);
                }
            }
            SET_QUEUE_BASE if word(body, 4)? == 0 => {}
            SET_QUEUE_ADDRESS => {
                let ring = self.ring(body)?;
                ring.queue.descriptors = long(body, 8)?;
                ring.queue.used = long(body, 16)?;
                ring.queue.available = long(body, 24)?;
            }
            SET_QUEUE_KICK => self.ring(body)?.kick = message.descriptor,
            SET_QUEUE_CALL => self.ring(body)?.call = message.descriptor,
            ENABLE_QUEUE if word(body, 4)? == 0 => return Ok(false),
            ENABLE_QUEUE => {
                let ring = self.ring(body)?;
                ring.queue.ready = ring.queue.size != 0;
            }
            _ => return Err(Error::Protocol("unexpected channel device request")),
        }
        Ok(true)
    }

    fn ring(&mut self, body: &[u8]) -> Result<&mut Ring, Error> {
        self.rings.get_mut(word(body, 0)? as usize).ok_or(MALFORMED)
    }

    fn answer_config(&self, body: &[u8]) -> Result<(), Error> {
        let wanted = word(body, 4)? as usize;
        if word(body, 0)? != 0 || body.len() != CONFIG_HEADER + wanted {
            return Err(MALFORMED);
        }
        let mut reply = body.to_vec();
        let address = GUEST_ADDRESS.to_le_bytes();
        reply[CONFIG_HEADER..].fill(0);
        for (target, source) in reply[CONFIG_HEADER..].iter_mut().zip(address) {
            *target = source;
        }
        self.answer(GET_CONFIG, &reply)
    }

    fn answer(&self, kind: u32, payload: &[u8]) -> Result<(), Error> {
        let mut bytes = Vec::from(kind.to_le_bytes());
        bytes.extend((VERSION | REPLY).to_le_bytes());
        bytes.extend((payload.len() as u32).to_le_bytes());
        bytes.extend(payload);
        if send(&self.stream, &bytes, SendFlags::NOSIGNAL)? == bytes.len() {
            Ok(())
        } else {
            Err(Error::Protocol("channel device reply was cut short"))
        }
    }

    fn receive(&self) -> Result<Option<Message>, Error> {
        let mut header = [0u8; HEADER];
        let (received, mut descriptor) = self.read(&mut header)?;
        if received == 0 {
            return Ok(None);
        }
        let length = word(&header, 8)? as usize;
        if received != HEADER || length > MAX_PAYLOAD || word(&header, 4)? & 0b11 != VERSION {
            return Err(MALFORMED);
        }
        let mut payload = vec![0u8; length];
        if length > 0 {
            let (received, late) = self.read(&mut payload)?;
            if received != length {
                return Err(MALFORMED);
            }
            descriptor = descriptor.or(late);
        }
        Ok(Some(Message {
            kind: word(&header, 0)?,
            payload,
            descriptor,
        }))
    }

    fn read(&self, target: &mut [u8]) -> Result<(usize, Option<OwnedFd>), Error> {
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(4))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let flags = RecvFlags::WAITALL | RecvFlags::CMSG_CLOEXEC;
        let mut parts = [IoSliceMut::new(target)];
        let received = recvmsg(&self.stream, &mut parts, &mut control, flags)?;
        let descriptor = control
            .drain()
            .filter_map(|message| match message {
                RecvAncillaryMessage::ScmRights(mut descriptors) => descriptors.next(),
                _ => None,
            })
            .next();
        Ok((received.bytes, descriptor))
    }
}

const MALFORMED: Error = Error::Protocol("malformed channel device request");

fn map(body: &[u8], file: &OwnedFd) -> Result<GuestMemory, Error> {
    let (start, size, offset) = (long(body, 8)?, long(body, 16)?, long(body, 32)?);
    if word(body, 0)? != 1 || long(body, 24)? != start || size == 0 || size > MAX_MEMORY {
        return Err(MALFORMED);
    }
    GuestMemory::mapped(file, start, size as usize, offset)
}

fn word(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk)
        .map(|chunk| u32::from_le_bytes(*chunk))
        .ok_or(MALFORMED)
}

fn long(bytes: &[u8], offset: usize) -> Result<u64, Error> {
    bytes
        .get(offset..)
        .and_then(<[u8]>::first_chunk)
        .map(|chunk| u64::from_le_bytes(*chunk))
        .ok_or(MALFORMED)
}
