mod state;

use std::sync::atomic::{AtomicBool, Ordering};

use kvm_bindings::{CpuId, KVM_MAX_CPUID_ENTRIES, Msrs, kvm_cpuid_entry2, kvm_fpu, kvm_msr_entry};
use kvm_ioctls::{Kvm, VcpuExit, VcpuFd, VmFd};

use crate::Error;
use crate::boot;
use crate::bus::Bus;

pub(crate) use state::CpuState;

const HYPERVISOR: u32 = 1 << 31;
const TSC_DEADLINE: u32 = 1 << 24;
const VMX: u32 = 1 << 5;
const SVM: u32 = 1 << 2;

const MSR_MISC_ENABLE: u32 = 0x1a0;
const MSR_MTRR_DEFAULT: u32 = 0x2ff;
const FAST_STRINGS: u64 = 1;
const WRITE_BACK_ENABLED: u64 = (1 << 11) | 6;

const LAPIC_LINT0: usize = 0x350;
const LAPIC_LINT1: usize = 0x360;
const DELIVER_EXTERNAL: u32 = 0x700;
const DELIVER_NMI: u32 = 0x400;

pub(crate) struct Vcpu {
    fd: VcpuFd,
}

enum Exit {
    Handled,
    Interrupted,
    Ended,
}

impl Vcpu {
    pub(crate) fn boot(kvm: &Kvm, vm: &VmFd, id: u8, count: u8, entry: u64) -> Result<Self, Error> {
        let cpu = Self::create(kvm, vm, id, count)?;
        cpu.start_at(entry)?;
        Ok(cpu)
    }

    pub(crate) fn restore(
        kvm: &Kvm,
        vm: &VmFd,
        id: u8,
        count: u8,
        state: &CpuState,
    ) -> Result<Self, Error> {
        let cpu = Self::create(kvm, vm, id, count)?;
        state.restore(&cpu.fd)?;
        Ok(cpu)
    }

    fn create(kvm: &Kvm, vm: &VmFd, id: u8, count: u8) -> Result<Self, Error> {
        let fail = |action: &'static str| move |error| Error::Kvm(action, error);
        let fd = vm
            .create_vcpu(u64::from(id))
            .map_err(fail("create a virtual CPU"))?;
        let mut features = kvm
            .get_supported_cpuid(KVM_MAX_CPUID_ENTRIES)
            .map_err(fail("list CPU features"))?;
        shape_features(&mut features, id, count);
        fd.set_cpuid2(&features).map_err(fail("set CPU features"))?;
        Ok(Self { fd })
    }

    fn start_at(&self, entry: u64) -> Result<(), Error> {
        let fail = |action: &'static str| move |error| Error::Kvm(action, error);
        let fd = &self.fd;
        let registers = [
            (MSR_MISC_ENABLE, FAST_STRINGS),
            (MSR_MTRR_DEFAULT, WRITE_BACK_ENABLED),
        ];
        let registers = registers.map(|(index, data)| kvm_msr_entry {
            index,
            data,
            ..Default::default()
        });
        let registers =
            Msrs::from_entries(&registers).map_err(|_| Error::Shape("too many CPU registers"))?;
        fd.set_msrs(&registers)
            .map_err(fail("set model registers"))?;

        let mut special = fd.get_sregs().map_err(fail("read special registers"))?;
        boot::enter_long_mode(&mut special);
        fd.set_sregs(&special)
            .map_err(fail("set special registers"))?;
        fd.set_regs(&boot::entry_registers(entry))
            .map_err(fail("set registers"))?;
        fd.set_fpu(&kvm_fpu {
            fcw: 0x37f,
            mxcsr: 0x1f80,
            ..Default::default()
        })
        .map_err(fail("set floating point state"))?;

        let mut apic = fd.get_lapic().map_err(fail("read the local APIC"))?;
        for (offset, value) in [(LAPIC_LINT0, DELIVER_EXTERNAL), (LAPIC_LINT1, DELIVER_NMI)] {
            for (register, byte) in apic.regs[offset..].iter_mut().zip(value.to_le_bytes()) {
                *register = byte.cast_signed();
            }
        }
        fd.set_lapic(&apic).map_err(fail("set the local APIC"))
    }

    pub(crate) fn run(&mut self, bus: &Bus) -> Result<(), Error> {
        while !matches!(self.step(bus)?, Exit::Ended) {}
        Ok(())
    }

    pub(crate) fn run_until_paused(
        mut self,
        kvm: &Kvm,
        bus: &Bus,
        paused: &AtomicBool,
    ) -> Result<CpuState, Error> {
        let model_registers = state::model_registers(kvm)?;
        loop {
            match self.step(bus)? {
                Exit::Interrupted if paused.load(Ordering::Acquire) => {
                    return CpuState::capture(&self.fd, &model_registers);
                }
                Exit::Handled | Exit::Interrupted => {}
                Exit::Ended => return Err(Error::Cpu("the guest ended too early".into())),
            }
        }
    }

    fn step(&mut self, bus: &Bus) -> Result<Exit, Error> {
        match self.fd.run() {
            Ok(VcpuExit::MmioRead(address, data)) => bus.read(address, data)?,
            Ok(VcpuExit::MmioWrite(address, data)) => bus.write(address, data)?,
            Ok(VcpuExit::IoIn(port, data)) => bus.port_read(port, data),
            Ok(VcpuExit::IoOut(port, data)) => {
                if bus.port_write(port, data)? {
                    return Ok(Exit::Ended);
                }
            }
            Ok(VcpuExit::Shutdown) => return Ok(Exit::Ended),
            Ok(exit) => return Err(Error::Cpu(format!("{exit:?}"))),
            Err(error) if matches!(error.errno(), EINTR | EAGAIN) => return Ok(Exit::Interrupted),
            Err(error) => return Err(Error::Kvm("run a virtual CPU", error)),
        }
        Ok(Exit::Handled)
    }
}

const EINTR: i32 = rustix::io::Errno::INTR.raw_os_error();
const EAGAIN: i32 = rustix::io::Errno::AGAIN.raw_os_error();

fn shape_features(features: &mut CpuId, id: u8, count: u8) {
    let id = u32::from(id);
    let count = u32::from(count);
    for entry in features.as_mut_slice() {
        match entry.function {
            0x1 => {
                entry.ebx = (entry.ebx & 0xffff) | (count << 16) | (id << 24);
                entry.ecx = (entry.ecx | HYPERVISOR | TSC_DEADLINE) & !VMX;
            }
            0xb | 0x1f => topology(entry, id, count),
            0x8000_0001 => entry.ecx &= !SVM,
            0x8000_001e => entry.eax = id,
            _ => {}
        }
    }
}

fn topology(entry: &mut kvm_cpuid_entry2, id: u32, count: u32) {
    (entry.eax, entry.ebx, entry.ecx) = match entry.index {
        0 => (0, 1, 1 << 8),
        1 => (
            count.next_power_of_two().trailing_zeros(),
            count,
            1 | (2 << 8),
        ),
        index => (0, 0, index),
    };
    entry.edx = id;
}
