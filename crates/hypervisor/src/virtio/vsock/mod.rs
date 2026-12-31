pub(crate) mod connection;
mod frontend;
pub(crate) mod packet;
mod service;

use std::os::fd::OwnedFd;
use std::sync::Arc;

use super::{Backend, Identity, Queue};
use crate::Error;
use crate::memory::GuestMemory;

pub use frontend::serve_channel;
pub(crate) use service::Service;

pub(crate) const GUEST_ADDRESS: u64 = 3;
const DEVICE: u32 = 19;
const RECEIVE: usize = 0;
const TRANSMIT: usize = 1;

pub(crate) struct Vsock {
    wake: Option<Arc<OwnedFd>>,
}

impl Vsock {
    pub(crate) fn new(wake: Arc<OwnedFd>) -> Self {
        Self { wake: Some(wake) }
    }

    pub(crate) fn without_wake() -> Self {
        Self { wake: None }
    }
}

impl Backend for Vsock {
    fn identity(&self) -> Identity {
        Identity {
            device: DEVICE,
            features: 0,
            config: Vec::from(GUEST_ADDRESS.to_le_bytes()),
            queues: 3,
        }
    }

    fn notified(&mut self, _: &mut [Queue], _: &GuestMemory) -> Result<bool, Error> {
        if let Some(wake) = &self.wake {
            rustix::io::write(wake, &1u64.to_ne_bytes())?;
        }
        Ok(false)
    }
}
