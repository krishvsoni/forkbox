use rustix::rand::{GetRandomFlags, getrandom};

use super::{Backend, Identity, Queue};
use crate::Error;
use crate::memory::GuestMemory;

const DEVICE: u32 = 4;
const MAX_REQUEST: usize = 256;

pub(crate) struct Entropy;

impl Backend for Entropy {
    fn identity(&self) -> Identity {
        Identity {
            device: DEVICE,
            features: 0,
            config: Vec::new(),
            queues: 1,
        }
    }

    fn notified(&mut self, queues: &mut [Queue], memory: &GuestMemory) -> Result<bool, Error> {
        let mut served = false;
        for queue in queues {
            while let Some(chain) = queue.pop(memory)? {
                let mut random = [0u8; MAX_REQUEST];
                let wanted = chain.capacity().min(MAX_REQUEST);
                let filled = getrandom(&mut random[..wanted], GetRandomFlags::empty())?;
                chain.scatter(memory, &random[..filled])?;
                queue.finish(memory, &chain, filled)?;
                served = true;
            }
        }
        Ok(served)
    }
}
