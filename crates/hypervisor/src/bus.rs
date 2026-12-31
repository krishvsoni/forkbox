use std::sync::{Arc, Mutex, PoisonError};

use crate::Error;
use crate::memory::GuestMemory;
use crate::serial::Serial;
use crate::virtio::Slot;

pub(crate) const DEVICE_BASE: u64 = 0xd000_0000;
pub(crate) const DEVICE_SIZE: u64 = 0x1000;

const SERIAL: std::ops::Range<u16> = 0x3f8..0x400;
const KEYBOARD_CONTROLLER: u16 = 0x64;
const RESET: u8 = 0xfe;

pub(crate) struct Bus {
    pub memory: Arc<GuestMemory>,
    pub slots: Vec<Arc<Slot>>,
    pub serial: Option<Mutex<Serial>>,
}

impl Bus {
    pub(crate) fn read(&self, address: u64, data: &mut [u8]) -> Result<(), Error> {
        data.fill(0);
        if let Some((slot, offset)) = self.find(address) {
            slot.lock().read(offset, data);
        }
        Ok(())
    }

    pub(crate) fn write(&self, address: u64, data: &[u8]) -> Result<(), Error> {
        match self.find(address) {
            Some((slot, offset)) => slot.write(offset, data, &self.memory),
            None => Ok(()),
        }
    }

    pub(crate) fn port_read(&self, port: u16, data: &mut [u8]) {
        data.fill(if port == KEYBOARD_CONTROLLER { 0 } else { 0xff });
        if let (Some(serial), true, [byte]) = (&self.serial, SERIAL.contains(&port), data) {
            let mut serial = serial.lock().unwrap_or_else(PoisonError::into_inner);
            *byte = serial.read(port - SERIAL.start);
        }
    }

    pub(crate) fn port_write(&self, port: u16, data: &[u8]) -> Result<bool, Error> {
        if port == KEYBOARD_CONTROLLER && data == [RESET] {
            return Ok(true);
        }
        if let (Some(serial), true, [byte]) = (&self.serial, SERIAL.contains(&port), data) {
            let mut serial = serial.lock().unwrap_or_else(PoisonError::into_inner);
            serial.write(port - SERIAL.start, *byte)?;
        }
        Ok(false)
    }

    fn find(&self, address: u64) -> Option<(&Slot, u64)> {
        let offset = address.checked_sub(DEVICE_BASE)?;
        let index = usize::try_from(offset / DEVICE_SIZE).ok()?;
        Some((self.slots.get(index)?, offset % DEVICE_SIZE))
    }
}
