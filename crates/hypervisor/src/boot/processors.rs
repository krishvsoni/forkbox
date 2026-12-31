use crate::Error;
use crate::memory::GuestMemory;

const FLOATING_POINTER: u64 = super::LOW_MEMORY_END;
const TABLE: u64 = FLOATING_POINTER + 16;
const LOCAL_APIC: u32 = 0xfee0_0000;
const IO_APIC: u32 = 0xfec0_0000;
const APIC_VERSION: u8 = 0x14;
const INTERRUPT_LINES: u8 = 16;

const PROCESSOR: u8 = 0;
const BUS: u8 = 1;
const IO_APIC_ENTRY: u8 = 2;
const IO_INTERRUPT: u8 = 3;
const LOCAL_INTERRUPT: u8 = 4;

const VECTORED: u8 = 0;
const NON_MASKABLE: u8 = 1;
const EXTERNAL: u8 = 3;

pub(crate) fn describe(memory: &GuestMemory, count: u8) -> Result<(), Error> {
    let mut entries = Vec::new();
    for id in 0..count {
        let flags = if id == 0 { 0b11 } else { 0b01 };
        entries.extend([PROCESSOR, id, APIC_VERSION, flags]);
        entries.extend(0x600u32.to_le_bytes());
        entries.extend(0x201u32.to_le_bytes());
        entries.extend([0; 8]);
    }
    entries.extend([BUS, 0]);
    entries.extend(*b"ISA   ");
    entries.extend([IO_APIC_ENTRY, count, APIC_VERSION, 1]);
    entries.extend(IO_APIC.to_le_bytes());
    for line in 0..INTERRUPT_LINES {
        entries.extend([IO_INTERRUPT, VECTORED, 0, 0, 0, line, count, line]);
    }
    entries.extend([LOCAL_INTERRUPT, EXTERNAL, 0, 0, 0, 0, 0, 0]);
    entries.extend([LOCAL_INTERRUPT, NON_MASKABLE, 0, 0, 0, 0, 0xff, 1]);

    let total = u16::from(count) + u16::from(INTERRUPT_LINES) + 4;
    let mut table = Vec::from(*b"PCMP");
    table.extend((44 + entries.len() as u16).to_le_bytes());
    table.extend([4, 0]);
    table.extend(*b"FORKBOX ");
    table.extend(*b"MICROVM     ");
    table.extend([0; 6]);
    table.extend(total.to_le_bytes());
    table.extend(LOCAL_APIC.to_le_bytes());
    table.extend([0; 4]);
    table.extend(entries);
    table[7] = checksum(&table);

    let mut pointer = Vec::from(*b"_MP_");
    pointer.extend((TABLE as u32).to_le_bytes());
    pointer.extend([1, 4, 0, 0, 0, 0, 0, 0]);
    pointer[10] = checksum(&pointer);
    memory.write(FLOATING_POINTER, &pointer)?;
    memory.write(TABLE, &table)
}

fn checksum(bytes: &[u8]) -> u8 {
    bytes
        .iter()
        .fold(0u8, |sum, byte| sum.wrapping_add(*byte))
        .wrapping_neg()
}
