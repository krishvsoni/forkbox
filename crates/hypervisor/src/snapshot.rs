use std::fs::File;
use std::io::{BufReader, BufWriter, Write};
use std::os::unix::fs::FileExt;

use kvm_bindings::{
    KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE, kvm_clock_data, kvm_irqchip,
    kvm_pit_state2,
};
use kvm_ioctls::VmFd;
use serde::{Deserialize, Serialize};

use crate::Error;
use crate::memory::GuestMemory;
use crate::vcpu::CpuState;
use crate::virtio::TransportState;

const REGION: usize = 64 << 10;
const INTERRUPT_CHIPS: [u32; 3] = [
    KVM_IRQCHIP_PIC_MASTER,
    KVM_IRQCHIP_PIC_SLAVE,
    KVM_IRQCHIP_IOAPIC,
];

pub struct Snapshot {
    pub memory: File,
    pub state: File,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ChipState {
    interrupts: Vec<kvm_irqchip>,
    timer: kvm_pit_state2,
    clock: kvm_clock_data,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct MachineState {
    pub cpus: Vec<CpuState>,
    pub chips: ChipState,
    pub devices: Vec<TransportState>,
}

impl ChipState {
    pub(crate) fn capture(vm: &VmFd) -> Result<Self, Error> {
        let fail = |error| Error::Kvm("read the state of the machine", error);
        let interrupts = INTERRUPT_CHIPS.map(|chip_id| {
            let mut chip = kvm_irqchip {
                chip_id,
                ..Default::default()
            };
            vm.get_irqchip(&mut chip).map(|()| chip)
        });
        Ok(Self {
            interrupts: interrupts
                .into_iter()
                .collect::<Result<_, _>>()
                .map_err(fail)?,
            timer: vm.get_pit2().map_err(fail)?,
            clock: vm.get_clock().map_err(fail)?,
        })
    }

    pub(crate) fn restore(&self, vm: &VmFd) -> Result<(), Error> {
        let fail = |error| Error::Kvm("restore the state of the machine", error);
        for chip in &self.interrupts {
            vm.set_irqchip(chip).map_err(fail)?;
        }
        vm.set_pit2(&self.timer).map_err(fail)?;
        let clock = kvm_clock_data {
            clock: self.clock.clock,
            ..Default::default()
        };
        vm.set_clock(&clock).map_err(fail)
    }
}

impl MachineState {
    pub(crate) fn load(file: &File) -> Result<Self, Error> {
        serde_json::from_reader(BufReader::new(file))
            .map_err(|_| Error::Snapshot("the saved state is unreadable"))
    }

    pub(crate) fn save(&self, file: &File) -> Result<(), Error> {
        let mut writer = BufWriter::new(file);
        serde_json::to_writer(&mut writer, self)
            .map_err(|_| Error::Snapshot("the state cannot be written"))?;
        writer.flush()?;
        Ok(file.sync_all()?)
    }
}

pub(crate) fn save_memory(memory: &GuestMemory, file: &File) -> Result<(), Error> {
    file.set_len(memory.size())?;
    let mut region = vec![0u8; REGION];
    for address in (0..memory.size()).step_by(REGION) {
        memory.read(address, &mut region)?;
        if region.iter().any(|byte| *byte != 0) {
            file.write_all_at(&region, address)?;
        }
    }
    Ok(file.sync_all()?)
}
