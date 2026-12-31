mod block;
mod entropy;
mod queue;
#[cfg(test)]
mod tests;
mod transport;
pub(crate) mod vsock;

use std::sync::{Mutex, MutexGuard, PoisonError};

use vmm_sys_util::eventfd::EventFd;

use crate::Error;
use crate::memory::GuestMemory;

pub(crate) use block::Block;
pub(crate) use entropy::Entropy;
pub(crate) use queue::Queue;
pub(crate) use transport::Transport;

pub(crate) struct Identity {
    pub device: u32,
    pub features: u64,
    pub config: Vec<u8>,
    pub queues: usize,
}

pub(crate) trait Backend: Send {
    fn identity(&self) -> Identity;

    fn notified(&mut self, queues: &mut [Queue], memory: &GuestMemory) -> Result<bool, Error>;
}

pub(crate) struct Slot {
    transport: Mutex<Transport>,
    backend: Mutex<Box<dyn Backend>>,
}

impl Slot {
    pub(crate) fn new(backend: Box<dyn Backend>, line: EventFd) -> Self {
        Self {
            transport: Mutex::new(Transport::new(backend.identity(), line)),
            backend: Mutex::new(backend),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Transport> {
        self.transport
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn write(
        &self,
        offset: u64,
        data: &[u8],
        memory: &GuestMemory,
    ) -> Result<(), Error> {
        let mut transport = self.lock();
        if transport.write(offset, data) {
            let mut backend = self.backend.lock().unwrap_or_else(PoisonError::into_inner);
            if backend.notified(&mut transport.queues, memory)? {
                transport.interrupt()?;
            }
        }
        Ok(())
    }
}
