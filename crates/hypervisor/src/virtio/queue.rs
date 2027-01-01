use serde::{Deserialize, Serialize};

use crate::Error;
use crate::memory::GuestMemory;

const HAS_NEXT: u16 = 1;
const DEVICE_WRITES: u16 = 2;
const INDIRECT: u16 = 4;

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct Queue {
    pub size: u16,
    pub ready: bool,
    pub descriptors: u64,
    pub available: u64,
    pub used: u64,
    next_available: u16,
    next_used: u16,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Segment {
    pub address: u64,
    pub length: usize,
}

#[derive(Debug, Default)]
pub(crate) struct Chain {
    head: u16,
    pub readable: Vec<Segment>,
    pub writable: Vec<Segment>,
}

impl Queue {
    pub(crate) const MAX_SIZE: u16 = 256;

    pub(crate) fn has_valid_size(&self) -> bool {
        self.size.is_power_of_two() && self.size <= Self::MAX_SIZE
    }

    pub(crate) fn pop(&mut self, memory: &GuestMemory) -> Result<Option<Chain>, Error> {
        if !self.ready {
            return Ok(None);
        }
        let waiting = memory
            .load(offset(self.available, 2)?)?
            .wrapping_sub(self.next_available);
        if waiting == 0 {
            return Ok(None);
        }
        if waiting > self.size {
            return Err(Error::Protocol("available ring ran ahead"));
        }
        let slot = u64::from(self.next_available % self.size);
        let head = u16::from_le_bytes(memory.array(offset(self.available, 4 + slot * 2)?)?);
        let chain = self.walk(head, memory)?;
        self.next_available = self.next_available.wrapping_add(1);
        Ok(Some(chain))
    }

    pub(crate) fn put_back(&mut self) {
        self.next_available = self.next_available.wrapping_sub(1);
    }

    pub(crate) fn finish(
        &mut self,
        memory: &GuestMemory,
        chain: &Chain,
        written: usize,
    ) -> Result<(), Error> {
        let slot = u64::from(self.next_used % self.size);
        let mut entry = [0u8; 8];
        entry[..4].copy_from_slice(&u32::from(chain.head).to_le_bytes());
        entry[4..].copy_from_slice(&(written as u32).to_le_bytes());
        memory.write(offset(self.used, 4 + slot * 8)?, &entry)?;
        self.next_used = self.next_used.wrapping_add(1);
        memory.store(offset(self.used, 2)?, self.next_used)
    }

    fn walk(&self, head: u16, memory: &GuestMemory) -> Result<Chain, Error> {
        let mut chain = Chain {
            head,
            ..Chain::default()
        };
        let mut index = head;
        for _ in 0..self.size {
            if index >= self.size {
                return Err(Error::Protocol("descriptor index is too large"));
            }
            let entry: [u8; 16] = memory.array(offset(self.descriptors, u64::from(index) * 16)?)?;
            let [
                a0,
                a1,
                a2,
                a3,
                a4,
                a5,
                a6,
                a7,
                l0,
                l1,
                l2,
                l3,
                f0,
                f1,
                n0,
                n1,
            ] = entry;
            let segment = Segment {
                address: u64::from_le_bytes([a0, a1, a2, a3, a4, a5, a6, a7]),
                length: u32::from_le_bytes([l0, l1, l2, l3]) as usize,
            };
            memory.check(segment.address, segment.length)?;
            let flags = u16::from_le_bytes([f0, f1]);
            if flags & INDIRECT != 0 {
                return Err(Error::Protocol("indirect descriptors were not offered"));
            }
            if flags & DEVICE_WRITES != 0 {
                chain.writable.push(segment);
            } else if chain.writable.is_empty() {
                chain.readable.push(segment);
            } else {
                return Err(Error::Protocol("readable descriptor after a writable one"));
            }
            if flags & HAS_NEXT == 0 {
                return Ok(chain);
            }
            index = u16::from_le_bytes([n0, n1]);
        }
        Err(Error::Protocol("descriptor chain is a loop"))
    }
}

impl Chain {
    pub(crate) fn capacity(&self) -> usize {
        self.writable
            .iter()
            .fold(0, |sum, segment| sum.saturating_add(segment.length))
    }

    pub(crate) fn gather(&self, memory: &GuestMemory, limit: usize) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        for segment in &self.readable {
            let start = bytes.len();
            if segment.length > limit - start {
                return Err(Error::Protocol("message is too large"));
            }
            bytes.resize(start + segment.length, 0);
            memory.read(segment.address, &mut bytes[start..])?;
        }
        Ok(bytes)
    }

    pub(crate) fn scatter(&self, memory: &GuestMemory, mut bytes: &[u8]) -> Result<(), Error> {
        for segment in &self.writable {
            let (part, rest) = bytes.split_at(segment.length.min(bytes.len()));
            memory.write(segment.address, part)?;
            bytes = rest;
        }
        if bytes.is_empty() {
            Ok(())
        } else {
            Err(Error::Protocol("buffer is too small"))
        }
    }
}

fn offset(base: u64, distance: u64) -> Result<u64, Error> {
    base.checked_add(distance).ok_or(Error::OutOfRange)
}
