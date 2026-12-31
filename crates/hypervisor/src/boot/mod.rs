mod kernel;
mod processors;

use kvm_bindings::{kvm_regs, kvm_segment, kvm_sregs};

use crate::Error;
use crate::memory::GuestMemory;

pub(crate) use kernel::load as load_kernel;
pub(crate) use processors::describe as describe_processors;

const GDT: u64 = 0x500;
const IDT: u64 = 0x520;
const BOOT_PARAMS: u64 = 0x7000;
const STACK: u64 = 0x8ff0;
const PML4: u64 = 0x9000;
const PDPT: u64 = 0xa000;
const DIRECTORY: u64 = 0xb000;
const COMMAND_LINE: u64 = 0x20000;
const MAX_COMMAND_LINE: usize = 2048;
const LOW_MEMORY_END: u64 = 0x9fc00;
const HIGH_MEMORY: u64 = 0x10_0000;

const GDT_ENTRIES: [u64; 4] = [0, 0, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff];
const CODE_SELECTOR: u16 = 0x10;
const DATA_SELECTOR: u16 = 0x18;

const PRESENT_WRITABLE: u64 = 0b11;
const LARGE_PAGE: u64 = 1 << 7;
const CR0_PROTECTED: u64 = 1;
const CR0_PAGING: u64 = 1 << 31;
const CR4_PAE: u64 = 1 << 5;
const EFER_LONG_MODE: u64 = (1 << 8) | (1 << 10);

pub(crate) fn write_tables(memory: &GuestMemory, command_line: &str) -> Result<(), Error> {
    for (index, entry) in (0u64..).zip(GDT_ENTRIES) {
        memory.write(GDT + index * 8, &entry.to_le_bytes())?;
    }
    memory.write(PML4, &(PDPT | PRESENT_WRITABLE).to_le_bytes())?;
    memory.write(PDPT, &(DIRECTORY | PRESENT_WRITABLE).to_le_bytes())?;
    for index in 0..512u64 {
        let entry = (index << 21) | PRESENT_WRITABLE | LARGE_PAGE;
        memory.write(DIRECTORY + index * 8, &entry.to_le_bytes())?;
    }
    if command_line.len() >= MAX_COMMAND_LINE {
        return Err(Error::Shape("kernel command line is too long"));
    }
    memory.write(COMMAND_LINE, command_line.as_bytes())?;
    memory.write(BOOT_PARAMS, &boot_params(memory.size()))
}

fn boot_params(memory_size: u64) -> [u8; 4096] {
    let mut page = [0u8; 4096];
    let mut put = |offset: usize, bytes: &[u8]| {
        page[offset..offset + bytes.len()].copy_from_slice(bytes);
    };
    put(0x1fe, &0xaa55u16.to_le_bytes());
    put(0x202, b"HdrS");
    put(0x206, &0x020fu16.to_le_bytes());
    put(0x210, &[0xff, 1]);
    put(0x228, &(COMMAND_LINE as u32).to_le_bytes());
    put(0x230, &0x100_0000u32.to_le_bytes());
    put(0x238, &(MAX_COMMAND_LINE as u32).to_le_bytes());
    let ranges = [
        (0, LOW_MEMORY_END),
        (HIGH_MEMORY, memory_size - HIGH_MEMORY),
    ];
    put(0x1e8, &[ranges.len() as u8]);
    for (index, (start, length)) in ranges.into_iter().enumerate() {
        let entry = 0x2d0 + index * 20;
        put(entry, &start.to_le_bytes());
        put(entry + 8, &length.to_le_bytes());
        put(entry + 16, &1u32.to_le_bytes());
    }
    page
}

pub(crate) fn entry_registers(entry: u64) -> kvm_regs {
    kvm_regs {
        rflags: 2,
        rip: entry,
        rsp: STACK,
        rbp: STACK,
        rsi: BOOT_PARAMS,
        ..Default::default()
    }
}

pub(crate) fn enter_long_mode(registers: &mut kvm_sregs) {
    let code = kvm_segment {
        base: 0,
        limit: 0xffff_ffff,
        selector: CODE_SELECTOR,
        type_: 0b1011,
        present: 1,
        s: 1,
        l: 1,
        g: 1,
        ..Default::default()
    };
    let data = kvm_segment {
        selector: DATA_SELECTOR,
        type_: 0b0011,
        l: 0,
        db: 1,
        ..code
    };
    registers.cs = code;
    registers.ds = data;
    registers.es = data;
    registers.fs = data;
    registers.gs = data;
    registers.ss = data;
    registers.gdt.base = GDT;
    registers.gdt.limit = 31;
    registers.idt.base = IDT;
    registers.idt.limit = 7;
    registers.cr3 = PML4;
    registers.cr0 |= CR0_PROTECTED | CR0_PAGING;
    registers.cr4 |= CR4_PAE;
    registers.efer |= EFER_LONG_MODE;
}
