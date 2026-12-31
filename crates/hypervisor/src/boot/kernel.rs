use std::fs::File;
use std::os::unix::fs::FileExt;

use crate::Error;
use crate::memory::GuestMemory;

const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const ELF64_LITTLE_ENDIAN: &[u8] = b"\x7fELF\x02\x01";
const X86_64: u16 = 62;
const LOADABLE: u32 = 1;
const CHUNK: usize = 1 << 20;

pub(crate) fn load(memory: &GuestMemory, file: &File) -> Result<u64, Error> {
    let mut header = [0u8; HEADER_SIZE];
    file.read_exact_at(&mut header, 0)?;
    if !header.starts_with(ELF64_LITTLE_ENDIAN) || u16_at(&header, 18) != X86_64 {
        return Err(Error::Kernel("not an x86-64 ELF file"));
    }
    if usize::from(u16_at(&header, 54)) != PROGRAM_HEADER_SIZE {
        return Err(Error::Kernel("unexpected program header size"));
    }
    let table = u64_at(&header, 32);
    let mut loaded = 0;
    for index in 0..u64::from(u16_at(&header, 56)) {
        let mut program = [0u8; PROGRAM_HEADER_SIZE];
        let offset = index * PROGRAM_HEADER_SIZE as u64;
        let position = table.checked_add(offset).ok_or(Error::Kernel("offset"))?;
        file.read_exact_at(&mut program, position)?;
        if u32_at(&program, 0) == LOADABLE {
            copy(
                memory,
                file,
                u64_at(&program, 8),
                u64_at(&program, 24),
                u64_at(&program, 32),
            )?;
            loaded += 1;
        }
    }
    if loaded == 0 {
        return Err(Error::Kernel("nothing to load"));
    }
    Ok(u64_at(&header, 24))
}

fn copy(
    memory: &GuestMemory,
    file: &File,
    mut offset: u64,
    mut address: u64,
    mut length: u64,
) -> Result<(), Error> {
    let mut chunk = vec![0u8; CHUNK];
    while length > 0 {
        let step = length.min(CHUNK as u64);
        let part = &mut chunk[..step as usize];
        file.read_exact_at(part, offset)?;
        memory.write(address, part)?;
        offset += step;
        address += step;
        length -= step;
    }
    Ok(())
}

fn field<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    let mut value = [0u8; N];
    value.copy_from_slice(&bytes[offset..offset + N]);
    value
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(field(bytes, offset))
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(field(bytes, offset))
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(field(bytes, offset))
}
