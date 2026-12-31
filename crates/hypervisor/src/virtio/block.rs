use std::fs::File;
use std::os::unix::fs::FileExt;

use super::queue::{Chain, Segment};
use super::{Backend, Identity, Queue};
use crate::Error;
use crate::memory::GuestMemory;

const DEVICE: u32 = 2;
const SECTOR: u64 = 512;
const MAX_SEGMENTS: u32 = 126;
const BUFFER: usize = 64 * 1024;

const SEGMENT_LIMIT: u64 = 1 << 2;
const READ_ONLY: u64 = 1 << 5;
const FLUSH: u64 = 1 << 9;

const READ_REQUEST: u32 = 0;
const WRITE_REQUEST: u32 = 1;
const FLUSH_REQUEST: u32 = 4;

const DONE: u8 = 0;
const FAILED: u8 = 1;
const UNSUPPORTED: u8 = 2;

pub(crate) struct Block {
    file: File,
    size: u64,
    read_only: bool,
    buffer: Vec<u8>,
}

impl Block {
    pub(crate) fn new(file: File, read_only: bool) -> Result<Self, Error> {
        let size = file.metadata()?.len();
        Ok(Self {
            size: size - size % SECTOR,
            file,
            read_only,
            buffer: vec![0; BUFFER],
        })
    }

    fn serve(&mut self, memory: &GuestMemory, chain: &Chain) -> Result<usize, Error> {
        let (Some((header, output)), Some((status, input))) =
            (chain.readable.split_first(), chain.writable.split_last())
        else {
            return Err(Error::Protocol("incomplete disk request"));
        };
        if header.length != 16 || status.length != 1 {
            return Err(Error::Protocol("malformed disk request"));
        }
        let kind = u32::from_le_bytes(memory.array(header.address)?);
        let sector = u64::from_le_bytes(memory.array(header.address + 8)?);
        let mut written = 0;
        let result = match kind {
            READ_REQUEST => match self.range(sector, input) {
                Some(position) => {
                    written = input.iter().map(|segment| segment.length).sum();
                    self.read(memory, position, input)
                }
                None => Ok(FAILED),
            },
            WRITE_REQUEST if !self.read_only => match self.range(sector, output) {
                Some(position) => self.write(memory, position, output),
                None => Ok(FAILED),
            },
            WRITE_REQUEST => Ok(FAILED),
            FLUSH_REQUEST => self.file.sync_data().map(|()| DONE).map_err(Error::Io),
            _ => Ok(UNSUPPORTED),
        };
        let code = match result {
            Ok(code) => code,
            Err(Error::Io(_)) => FAILED,
            Err(error) => return Err(error),
        };
        memory.write(status.address, &[code])?;
        Ok(written + 1)
    }

    fn range(&self, sector: u64, segments: &[Segment]) -> Option<u64> {
        let start = sector.checked_mul(SECTOR)?;
        let end = segments
            .iter()
            .try_fold(start, |end, part| end.checked_add(part.length as u64))?;
        (end <= self.size).then_some(start)
    }

    fn read(
        &mut self,
        memory: &GuestMemory,
        mut position: u64,
        segments: &[Segment],
    ) -> Result<u8, Error> {
        for (address, length) in pieces(segments) {
            let part = &mut self.buffer[..length];
            self.file.read_exact_at(part, position)?;
            memory.write(address, part)?;
            position += length as u64;
        }
        Ok(DONE)
    }

    fn write(
        &mut self,
        memory: &GuestMemory,
        mut position: u64,
        segments: &[Segment],
    ) -> Result<u8, Error> {
        for (address, length) in pieces(segments) {
            let part = &mut self.buffer[..length];
            memory.read(address, part)?;
            self.file.write_all_at(part, position)?;
            position += length as u64;
        }
        Ok(DONE)
    }
}

impl Backend for Block {
    fn identity(&self) -> Identity {
        let mut config = Vec::from((self.size / SECTOR).to_le_bytes());
        config.extend([0; 4]);
        config.extend(MAX_SEGMENTS.to_le_bytes());
        let access = if self.read_only { READ_ONLY } else { 0 };
        Identity {
            device: DEVICE,
            features: SEGMENT_LIMIT | FLUSH | access,
            config,
            queues: 1,
        }
    }

    fn notified(&mut self, queues: &mut [Queue], memory: &GuestMemory) -> Result<bool, Error> {
        let mut served = false;
        for queue in queues {
            while let Some(chain) = queue.pop(memory)? {
                let written = self.serve(memory, &chain)?;
                queue.finish(memory, &chain, written)?;
                served = true;
            }
        }
        Ok(served)
    }
}

fn pieces(segments: &[Segment]) -> impl Iterator<Item = (u64, usize)> + '_ {
    segments.iter().flat_map(|segment| {
        (0..segment.length).step_by(BUFFER).map(|start| {
            let length = (segment.length - start).min(BUFFER);
            (segment.address + start as u64, length)
        })
    })
}
