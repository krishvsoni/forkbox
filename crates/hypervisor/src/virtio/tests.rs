use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;

use rustix::event::{EventfdFlags, eventfd};
use rustix::fs::{MemfdFlags, memfd_create};

use super::vsock::connection::Connection;
use super::vsock::packet::{self as operation, Header};
use super::vsock::{Service, Vsock};
use super::{Backend, Block, Entropy, Queue, Slot};
use crate::memory::GuestMemory;
use vmm_sys_util::eventfd::EventFd;

const DESCRIPTORS: u64 = 0x1000;
const AVAILABLE: u64 = 0x2000;
const USED: u64 = 0x3000;
const HEADER: u64 = 0x4000;
const DATA: u64 = 0x5000;
const STATUS: u64 = 0x6000;
const NEXT: u16 = 1;
const DEVICE_WRITES: u16 = 2;

struct Guest {
    memory: GuestMemory,
    queues: [Queue; 1],
    sent: u16,
}

impl Guest {
    fn new() -> Self {
        let mut queue = Queue::default();
        queue.size = 8;
        queue.ready = true;
        queue.descriptors = DESCRIPTORS;
        queue.available = AVAILABLE;
        queue.used = USED;
        Self {
            memory: GuestMemory::new(0x10000).unwrap(),
            queues: [queue],
            sent: 0,
        }
    }

    fn describe(&self, index: u64, address: u64, length: u32, flags: u16, next: u16) {
        let mut entry = Vec::from(address.to_le_bytes());
        entry.extend(length.to_le_bytes());
        entry.extend(flags.to_le_bytes());
        entry.extend(next.to_le_bytes());
        self.memory.write(DESCRIPTORS + index * 16, &entry).unwrap();
    }

    fn offer(&mut self, head: u16) {
        let slot = AVAILABLE + 4 + u64::from(self.sent % 8) * 2;
        self.memory.write(slot, &head.to_le_bytes()).unwrap();
        self.sent += 1;
        self.memory.store(AVAILABLE + 2, self.sent).unwrap();
    }

    fn disk_request(&mut self, disk: &mut Block, kind: u32, sector: u64) -> u8 {
        self.memory.write(HEADER, &kind.to_le_bytes()).unwrap();
        self.memory
            .write(HEADER + 8, &sector.to_le_bytes())
            .unwrap();
        self.describe(0, HEADER, 16, NEXT, 1);
        let direction = if kind == 0 { DEVICE_WRITES } else { 0 };
        self.describe(1, DATA, 512, NEXT | direction, 2);
        self.describe(2, STATUS, 1, DEVICE_WRITES, 0);
        self.offer(0);
        assert!(disk.notified(&mut self.queues, &self.memory).unwrap());
        self.memory.array::<1>(STATUS).unwrap()[0]
    }
}

fn disk(read_only: bool) -> (Block, File) {
    let file = File::from(memfd_create("disk", MemfdFlags::CLOEXEC).unwrap());
    file.write_all_at(&[7; 1024], 0).unwrap();
    let copy = file.try_clone().unwrap();
    (Block::new(file, read_only).unwrap(), copy)
}

#[test]
fn disk_reads_and_writes_inside_its_size() {
    let (mut disk, file) = disk(false);
    let mut guest = Guest::new();
    assert_eq!(guest.disk_request(&mut disk, 0, 1), 0);
    assert_eq!(guest.memory.array::<512>(DATA).unwrap(), [7; 512]);
    guest.memory.write(DATA, &[9; 512]).unwrap();
    assert_eq!(guest.disk_request(&mut disk, 1, 1), 0);
    let mut sector = [0u8; 512];
    file.read_exact_at(&mut sector, 512).unwrap();
    assert_eq!(sector, [9; 512]);
}

#[test]
fn disk_refuses_sectors_past_the_end() {
    let (mut disk, file) = disk(false);
    let mut guest = Guest::new();
    for sector in [2, u64::MAX / 512, u64::MAX] {
        assert_eq!(guest.disk_request(&mut disk, 0, sector), 1);
        assert_eq!(guest.disk_request(&mut disk, 1, sector), 1);
    }
    assert_eq!(file.metadata().unwrap().len(), 1024);
}

#[test]
fn read_only_disk_refuses_writes() {
    let (mut disk, file) = disk(true);
    let mut guest = Guest::new();
    assert_eq!(guest.disk_request(&mut disk, 1, 0), 1);
    let mut sector = [0u8; 512];
    file.read_exact_at(&mut sector, 0).unwrap();
    assert_eq!(sector, [7; 512]);
}

#[test]
fn queue_rejects_buffers_outside_the_guest() {
    for (address, length) in [(0xffff, 2), (u64::MAX, 16), (0x10000, 1), (0, u32::MAX)] {
        let mut guest = Guest::new();
        guest.describe(0, address, length, DEVICE_WRITES, 0);
        guest.offer(0);
        let result = Entropy.notified(&mut guest.queues, &guest.memory);
        assert!(result.is_err(), "{address:#x} {length}");
    }
}

#[test]
fn queue_rejects_loops_and_bad_indexes() {
    let mut looping = Guest::new();
    looping.describe(0, DATA, 16, DEVICE_WRITES | NEXT, 0);
    looping.offer(0);
    assert!(looping.queues[0].pop(&looping.memory).is_err());

    let mut outside = Guest::new();
    outside.offer(8);
    assert!(outside.queues[0].pop(&outside.memory).is_err());

    let ahead = Guest::new();
    ahead.memory.store(AVAILABLE + 2, 9).unwrap();
    let mut queue = ahead.queues[0].clone();
    assert!(queue.pop(&ahead.memory).is_err());
}

#[test]
fn queue_rejects_rings_outside_the_guest() {
    let guest = Guest::new();
    for available in [u64::MAX, 0xffff, 0x10000] {
        let mut queue = guest.queues[0].clone();
        queue.available = available;
        assert!(queue.pop(&guest.memory).is_err());
    }
}

fn opened() -> (Connection, UnixStream) {
    let (ours, mut theirs) = UnixStream::pair().unwrap();
    ours.set_nonblocking(true).unwrap();
    let mut connection = Connection::new(ours, 40);
    theirs.write_all(b"CONNECT 5000\n").unwrap();
    let request = connection.greet().unwrap();
    assert_eq!(
        (request.operation, request.target_port),
        (operation::REQUEST, 5000)
    );
    let response = from_guest(operation::RESPONSE);
    assert!(connection.receive(&response, &[]).is_none());
    let mut greeting = [0u8; 6];
    theirs.read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting, b"OK 40\n");
    (connection, theirs)
}

fn from_guest(operation: u16) -> Header {
    Header {
        source_port: 5000,
        target_port: 40,
        operation,
        window: 8,
        ..Header::default()
    }
}

#[test]
fn channel_respects_the_guest_window() {
    let (mut connection, mut theirs) = opened();
    theirs.write_all(b"0123456789").unwrap();
    let mut buffer = [0u8; 64];
    let (header, count) = connection.take(&mut buffer).unwrap();
    assert_eq!((header.operation, count), (operation::DATA, 8));
    assert_eq!(connection.credit(), 0);
    let mut update = from_guest(operation::CREDIT_UPDATE);
    update.consumed = 8;
    assert!(connection.receive(&update, &[]).is_none());
    assert_eq!(connection.take(&mut buffer).unwrap().1, 2);
}

#[test]
fn channel_drops_a_guest_that_floods_it() {
    let (mut connection, _theirs) = opened();
    let data = from_guest(operation::DATA);
    let payload = vec![0u8; 64 * 1024];
    let refused = (0..64).any(|_| {
        connection
            .receive(&data, &payload)
            .is_some_and(|reply| reply.operation == operation::RESET)
    });
    assert!(refused && connection.is_closed());
}

#[test]
fn channel_closes_one_direction_at_a_time() {
    let (mut connection, mut theirs) = opened();
    theirs.shutdown(std::net::Shutdown::Write).unwrap();
    let mut buffer = [0u8; 64];
    let (header, _) = connection.take(&mut buffer).unwrap();
    assert_eq!(header.operation, operation::SHUTDOWN);
    assert!(!connection.is_closed());
    assert!(
        connection
            .receive(&from_guest(operation::DATA), b"late")
            .is_none()
    );
    let mut end = from_guest(operation::SHUTDOWN);
    end.flags = 3;
    let reply = connection.receive(&end, &[]).unwrap();
    assert_eq!(reply.operation, operation::RESET);
    drop(connection);
    let mut received = Vec::new();
    theirs.read_to_end(&mut received).unwrap();
    assert_eq!(received, b"late");
}

#[test]
fn packet_header_survives_a_round_trip() {
    let header = Header {
        source: 3,
        target: 2,
        length: 77,
        flags: 1,
        consumed: u32::MAX,
        ..from_guest(operation::DATA)
    };
    assert_eq!(Header::parse(&header.encode()), Some(header.clone()));
    assert_eq!(Header::parse(&header.encode()[..43]), None);
}

const RING: u16 = 256;
const RECEIVE_BASE: u64 = 0x10000;
const TRANSMIT_BASE: u64 = 0x20000;

fn full_ring(memory: &GuestMemory, base: u64, packet: &[u8], flags: u16) -> Queue {
    let mut queue = Queue::default();
    queue.size = RING;
    queue.ready = true;
    queue.descriptors = base;
    queue.available = base + 0x1000;
    queue.used = base + 0x2000;
    for index in 0..RING {
        let place = u64::from(index);
        let address = base + 0x4000 + place * 64;
        memory.write(address, packet).unwrap();
        let mut entry = Vec::from(address.to_le_bytes());
        entry.extend(44u32.to_le_bytes());
        entry.extend(flags.to_le_bytes());
        entry.extend([0, 0]);
        memory.write(base + place * 16, &entry).unwrap();
        memory
            .write(queue.available + 4 + place * 2, &index.to_le_bytes())
            .unwrap();
    }
    memory.store(queue.available + 2, RING).unwrap();
    queue
}

#[test]
fn a_guest_cannot_open_channels_or_stall_the_service() {
    let memory = Arc::new(GuestMemory::new(0x40000).unwrap());
    let wake = Arc::new(eventfd(0, EventfdFlags::NONBLOCK).unwrap());
    let line = EventFd::new(0).unwrap();
    let slot = Slot::new(Box::new(Vsock::new(Arc::clone(&wake))), line);
    let path = std::env::temp_dir().join(format!("forkbox-vsock-{}", std::process::id()));
    let listener = UnixListener::bind(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    let mut service = Service::new(
        listener,
        vec![wake.try_clone().unwrap()],
        Arc::clone(&memory),
        Arc::new(slot),
    );

    let request = Header {
        source: 3,
        target: 2,
        ..from_guest(operation::REQUEST)
    };
    let request = request.encode();
    let mut queues = [
        Queue::default(),
        full_ring(&memory, TRANSMIT_BASE, &request, 0),
    ];
    assert!(service.exchange(&mut queues).unwrap());
    queues[1] = full_ring(&memory, TRANSMIT_BASE, &request, 0);
    assert!(!service.exchange(&mut queues).unwrap());

    queues[0] = full_ring(&memory, RECEIVE_BASE, &[0; 44], DEVICE_WRITES);
    assert!(service.exchange(&mut queues).unwrap());
    assert_eq!(memory.load(queues[0].used + 2).unwrap(), RING);
    assert_eq!(memory.load(queues[1].used + 2).unwrap(), RING);
    let reply = memory.array::<44>(RECEIVE_BASE + 0x4000).unwrap();
    assert_eq!(Header::parse(&reply).unwrap().operation, operation::RESET);
}
