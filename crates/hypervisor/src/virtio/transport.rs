use serde::{Deserialize, Serialize};

use super::{Identity, Queue, Signal};
use crate::Error;

const MAGIC: u32 = 0x7472_6976;
const VERSION: u32 = 2;
const VENDOR: u32 = 0x584b_5246;
const MODERN: u64 = 1 << 32;
const CONFIG: u64 = 0x100;

const FEATURES_OK: u32 = 8;
const DRIVER_OK: u32 = 4;
const USED_BUFFER: u32 = 1;

pub(crate) struct Transport {
    identity: Identity,
    offered_page: u32,
    accepted_page: u32,
    accepted: u64,
    selected: usize,
    status: u32,
    pending: u32,
    lines: Vec<Box<dyn Signal>>,
    pub queues: Vec<Queue>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct TransportState {
    device: u32,
    accepted: u64,
    status: u32,
    pending: u32,
    queues: Vec<Queue>,
}

impl Transport {
    pub(crate) fn capture(&self) -> TransportState {
        TransportState {
            device: self.identity.device,
            accepted: self.accepted,
            status: self.status,
            pending: self.pending,
            queues: self.queues.clone(),
        }
    }

    pub(crate) fn restore(&mut self, state: TransportState) -> Result<(), Error> {
        let same_shape = state.device == self.identity.device
            && state.queues.len() == self.identity.queues
            && state.accepted & !(self.identity.features | MODERN) == 0;
        if !same_shape {
            return Err(Error::Snapshot("the saved devices are different"));
        }
        self.accepted = state.accepted;
        self.status = state.status;
        self.pending = state.pending;
        self.queues = state.queues;
        Ok(())
    }

    pub(crate) fn new(identity: Identity, lines: Vec<Box<dyn Signal>>) -> Self {
        Self {
            queues: vec![Queue::default(); identity.queues],
            identity,
            offered_page: 0,
            accepted_page: 0,
            accepted: 0,
            selected: 0,
            status: 0,
            pending: 0,
            lines,
        }
    }

    pub(crate) fn run_with(&mut self, queues: Vec<Queue>) {
        self.queues = queues;
        self.status = DRIVER_OK;
    }

    pub(crate) fn is_running(&self) -> bool {
        self.status & DRIVER_OK != 0
    }

    pub(crate) fn interrupt(&mut self) -> Result<(), Error> {
        self.pending |= USED_BUFFER;
        self.lines.iter().try_for_each(|line| line.raise())
    }

    pub(crate) fn read(&self, offset: u64, data: &mut [u8]) {
        if let Some(offset) = offset.checked_sub(CONFIG) {
            let start = usize::try_from(offset).unwrap_or(usize::MAX);
            let config = self.identity.config.get(start..).unwrap_or_default();
            for (target, source) in data.iter_mut().zip(config) {
                *target = *source;
            }
        } else if let Ok(target) = <&mut [u8; 4]>::try_from(data) {
            *target = self.register(offset).to_le_bytes();
        }
    }

    fn register(&self, offset: u64) -> u32 {
        let queue = self.queues.get(self.selected);
        match offset {
            0x00 => MAGIC,
            0x04 => VERSION,
            0x08 => self.identity.device,
            0x0c => VENDOR,
            0x10 => page(self.identity.features | MODERN, self.offered_page),
            0x34 => queue.map_or(0, |_| u32::from(Queue::MAX_SIZE)),
            0x44 => queue.map_or(0, |queue| u32::from(queue.ready)),
            0x60 => self.pending,
            0x70 => self.status,
            0xb0..=0xbc => u32::MAX,
            _ => 0,
        }
    }

    pub(crate) fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        let Ok(bytes) = <[u8; 4]>::try_from(data) else {
            return false;
        };
        let value = u32::from_le_bytes(bytes);
        match offset {
            0x14 => self.offered_page = value,
            0x20 => match self.accepted_page {
                0 => self.accepted = (self.accepted & !0xffff_ffff) | u64::from(value),
                1 => self.accepted = (self.accepted & 0xffff_ffff) | (u64::from(value) << 32),
                _ => {}
            },
            0x24 => self.accepted_page = value,
            0x30 => self.selected = value as usize,
            0x50 => return self.is_running(),
            0x64 => self.pending &= !value,
            0x70 => self.set_status(value),
            _ => self.configure(offset, value),
        }
        false
    }

    fn set_status(&mut self, value: u32) {
        if value == 0 {
            self.queues.fill(Queue::default());
            self.accepted = 0;
            self.pending = 0;
        }
        let offered = self.identity.features | MODERN;
        let acceptable = self.accepted & !offered == 0 && self.accepted & MODERN != 0;
        self.status = if acceptable {
            value
        } else {
            value & !(FEATURES_OK | DRIVER_OK)
        };
    }

    fn configure(&mut self, offset: u64, value: u32) {
        if self.is_running() {
            return;
        }
        let Some(queue) = self.queues.get_mut(self.selected) else {
            return;
        };
        match offset {
            0x38 => queue.size = u16::try_from(value).unwrap_or(0),
            0x44 => queue.ready = value == 1 && queue.has_valid_size(),
            0x80 => set_low(&mut queue.descriptors, value),
            0x84 => set_high(&mut queue.descriptors, value),
            0x90 => set_low(&mut queue.available, value),
            0x94 => set_high(&mut queue.available, value),
            0xa0 => set_low(&mut queue.used, value),
            0xa4 => set_high(&mut queue.used, value),
            _ => {}
        }
    }
}

fn page(features: u64, index: u32) -> u32 {
    match index {
        0 => features as u32,
        1 => (features >> 32) as u32,
        _ => 0,
    }
}

fn set_low(address: &mut u64, value: u32) {
    *address = (*address & !0xffff_ffff) | u64::from(value);
}

fn set_high(address: &mut u64, value: u32) {
    *address = (*address & 0xffff_ffff) | (u64::from(value) << 32);
}
