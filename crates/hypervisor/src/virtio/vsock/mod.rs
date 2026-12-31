pub(crate) mod connection;
pub(crate) mod packet;
mod service;

use std::os::fd::OwnedFd;
use std::sync::Arc;

use super::{Backend, Identity, Queue};
use crate::Error;
use crate::memory::GuestMemory;

pub(crate) use service::Service;

const DEVICE: u32 = 19;
const RECEIVE: usize = 0;
const TRANSMIT: usize = 1;

pub(crate) struct Vsock {
    guest: u64,
    wake: Arc<OwnedFd>,
}

impl Vsock {
    pub(crate) fn new(guest: u64, wake: Arc<OwnedFd>) -> Self {
        Self { guest, wake }
    }
}

impl Backend for Vsock {
    fn identity(&self) -> Identity {
        Identity {
            device: DEVICE,
            features: 0,
            config: Vec::from(self.guest.to_le_bytes()),
            queues: 3,
        }
    }

    fn notified(&mut self, _: &mut [Queue], _: &GuestMemory) -> Result<bool, Error> {
        rustix::io::write(&self.wake, &1u64.to_ne_bytes())?;
        Ok(false)
    }
}
