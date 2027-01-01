#![allow(unsafe_code)]

use kvm_bindings::{
    Msrs, kvm_debugregs, kvm_lapic_state, kvm_mp_state, kvm_msr_entry, kvm_regs, kvm_sregs,
    kvm_vcpu_events, kvm_xcrs, kvm_xsave,
};
use kvm_ioctls::{Kvm, VcpuFd};
use serde::{Deserialize, Serialize};

use super::MSR_MTRR_DEFAULT;
use crate::Error;

const MSR_TSC: u32 = 0x10;
const MSR_TSC_DEADLINE: u32 = 0x6e0;
const MSR_BATCH: usize = 64;
const ESSENTIAL: [u32; 9] = [
    MSR_TSC,
    0x174,
    0x277,
    MSR_MTRR_DEFAULT,
    0xc000_0081,
    0xc000_0082,
    0xc000_0084,
    0xc000_0102,
    0x4b56_4d01,
];

#[derive(Serialize, Deserialize)]
pub(crate) struct CpuState {
    run_state: kvm_mp_state,
    registers: kvm_regs,
    special: kvm_sregs,
    extended: kvm_xsave,
    extended_control: kvm_xcrs,
    debug: kvm_debugregs,
    apic: kvm_lapic_state,
    model: Vec<kvm_msr_entry>,
    events: kvm_vcpu_events,
}

fn failed(action: &'static str) -> impl Fn(kvm_ioctls::Error) -> Error {
    move |error| Error::Kvm(action, error)
}

impl CpuState {
    pub(super) fn capture(fd: &VcpuFd, model_registers: &[u32]) -> Result<Self, Error> {
        let read = || failed("read the state of a virtual CPU");
        Ok(Self {
            run_state: fd.get_mp_state().map_err(read())?,
            registers: fd.get_regs().map_err(read())?,
            special: fd.get_sregs().map_err(read())?,
            extended: fd.get_xsave().map_err(read())?,
            extended_control: fd.get_xcrs().map_err(read())?,
            debug: fd.get_debug_regs().map_err(read())?,
            apic: fd.get_lapic().map_err(read())?,
            model: read_model_registers(fd, model_registers)?,
            events: fd.get_vcpu_events().map_err(read())?,
        })
    }

    pub(super) fn restore(&self, fd: &VcpuFd) -> Result<(), Error> {
        let write = || failed("restore the state of a virtual CPU");
        fd.set_mp_state(self.run_state).map_err(write())?;
        fd.set_regs(&self.registers).map_err(write())?;
        fd.set_sregs(&self.special).map_err(write())?;
        unsafe { fd.set_xsave(&self.extended) }.map_err(write())?;
        fd.set_xcrs(&self.extended_control).map_err(write())?;
        fd.set_debug_regs(&self.debug).map_err(write())?;
        fd.set_lapic(&self.apic).map_err(write())?;
        for batch in self.model.chunks(MSR_BATCH) {
            write_model_registers(fd, batch)?;
        }
        fd.set_vcpu_events(&self.events).map_err(write())
    }
}

pub(super) fn model_registers(kvm: &Kvm) -> Result<Vec<u32>, Error> {
    let list = kvm
        .get_msr_index_list()
        .map_err(failed("list model registers"))?;
    let mut indices = list.as_slice().to_vec();
    indices.push(MSR_MTRR_DEFAULT);
    indices.sort_by_key(|index| *index == MSR_TSC_DEADLINE);
    Ok(indices)
}

fn read_model_registers(fd: &VcpuFd, indices: &[u32]) -> Result<Vec<kvm_msr_entry>, Error> {
    let mut found = Vec::new();
    for index in indices {
        let mut entry = list(&[kvm_msr_entry {
            index: *index,
            ..Default::default()
        }])?;
        let usable =
            matches!(fd.get_msrs(&mut entry), Ok(1)) && matches!(fd.set_msrs(&entry), Ok(1));
        if usable {
            found.extend_from_slice(entry.as_slice());
        }
    }
    let has = |index: &u32| found.iter().any(|entry| entry.index == *index);
    if ESSENTIAL.iter().all(has) {
        Ok(found)
    } else {
        Err(Error::Snapshot("a model register cannot be saved"))
    }
}

fn write_model_registers(fd: &VcpuFd, entries: &[kvm_msr_entry]) -> Result<(), Error> {
    let written = fd
        .set_msrs(&list(entries)?)
        .map_err(failed("restore model registers"))?;
    if written == entries.len() {
        Ok(())
    } else {
        Err(Error::Snapshot("a model register cannot be restored"))
    }
}

fn list(entries: &[kvm_msr_entry]) -> Result<Msrs, Error> {
    Msrs::from_entries(entries).map_err(|_| Error::Shape("too many CPU registers"))
}
