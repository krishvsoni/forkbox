use std::fs::File;
use std::os::unix::net::UnixListener;
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use kvm_bindings::{KVM_PIT_SPEAKER_DUMMY, kvm_pit_config};
use kvm_ioctls::{Kvm, VmFd};
use rustix::event::{EventfdFlags, eventfd};
use vmm_sys_util::eventfd::{EFD_CLOEXEC, EFD_NONBLOCK, EventFd};

use crate::Error;
use crate::boot;
use crate::bus::{Bus, DEVICE_BASE, DEVICE_SIZE};
use crate::memory::GuestMemory;
use crate::serial::Serial;
use crate::vcpu::Vcpu;
use crate::virtio::vsock::{Service, Vsock};
use crate::virtio::{Backend, Block, Entropy, Slot};

const MAX_CPUS: u8 = 16;
const MEMORY_RANGE: std::ops::RangeInclusive<u32> = 128..=3072;
const IDENTITY_MAP: u64 = 0xfffb_c000;
const TASK_STATE: usize = 0xfffb_d000;
const SERIAL_LINE: u32 = 4;
const FIRST_DEVICE_LINE: u32 = 5;
const GUEST_ADDRESS: u64 = 3;

pub struct Disk {
    pub file: File,
    pub read_only: bool,
}

pub struct MachineConfig {
    pub cpus: u8,
    pub memory_mib: u32,
    pub kernel: File,
    pub command_line: String,
    pub disks: Vec<Disk>,
    pub channel: UnixListener,
    pub console: bool,
}

pub struct Machine {
    cpus: Vec<Vcpu>,
    bus: Arc<Bus>,
    service: Service,
    _vm: VmFd,
}

impl Machine {
    pub fn build(config: MachineConfig) -> Result<Self, Error> {
        if !(1..=MAX_CPUS).contains(&config.cpus) {
            return Err(Error::Shape("between 1 and 16 CPUs"));
        }
        if !MEMORY_RANGE.contains(&config.memory_mib) {
            return Err(Error::Shape("between 128 and 3072 MiB of memory"));
        }
        let kvm = Kvm::new().map_err(|error| Error::Kvm("open", error))?;
        let vm = create_vm(&kvm)?;
        let memory = Arc::new(GuestMemory::new((config.memory_mib as usize) << 20)?);
        memory.attach(&vm)?;

        let flags = EventfdFlags::NONBLOCK | EventfdFlags::CLOEXEC;
        let wake = Arc::new(eventfd(0, flags)?);
        let mut backends: Vec<Box<dyn Backend>> = Vec::new();
        for disk in config.disks {
            backends.push(Box::new(Block::new(disk.file, disk.read_only)?));
        }
        backends.push(Box::new(Entropy));
        backends.push(Box::new(Vsock::new(GUEST_ADDRESS, Arc::clone(&wake))));

        let mut command_line = config.command_line;
        let mut slots = Vec::new();
        for (index, backend) in (0u32..).zip(backends) {
            let line = FIRST_DEVICE_LINE + index;
            slots.push(Arc::new(Slot::new(backend, interrupt_line(&vm, line)?)));
            let address = DEVICE_BASE + u64::from(index) * DEVICE_SIZE;
            command_line += &format!(" virtio_mmio.device=4K@{address:#x}:{line}");
        }
        let channel = slots
            .last()
            .map(Arc::clone)
            .ok_or(Error::Shape("no devices"))?;
        let service = Service::new(
            GUEST_ADDRESS,
            config.channel,
            wake,
            Arc::clone(&memory),
            channel,
        );

        let entry = boot::load_kernel(&memory, &config.kernel)?;
        boot::write_tables(&memory, &command_line)?;
        boot::describe_processors(&memory, config.cpus)?;
        let cpus = (0..config.cpus)
            .map(|id| Vcpu::new(&kvm, &vm, id, config.cpus, entry))
            .collect::<Result<_, _>>()?;
        let serial = if config.console {
            let line = interrupt_line(&vm, SERIAL_LINE)?;
            Some(Mutex::new(Serial::new(line)))
        } else {
            None
        };
        Ok(Self {
            cpus,
            bus: Arc::new(Bus {
                memory,
                slots,
                serial,
            }),
            service,
            _vm: vm,
        })
    }

    pub fn run<E: From<Error>>(self, lock_down: impl FnOnce() -> Result<(), E>) -> Result<(), E> {
        let parties = self.cpus.len() + 2;
        let started = Arc::new(Barrier::new(parties));
        let locked = Arc::new(Barrier::new(parties));
        let (sender, ended) = channel();
        let start = |work: Box<dyn FnOnce() -> Result<(), Error> + Send>| {
            let (started, locked) = (Arc::clone(&started), Arc::clone(&locked));
            let sender = sender.clone();
            thread::spawn(move || {
                let mut report = Report {
                    sender,
                    result: Some(Err(Error::Cpu("thread panicked".into()))),
                };
                started.wait();
                locked.wait();
                report.result = Some(work());
            });
        };
        for mut cpu in self.cpus {
            let bus = Arc::clone(&self.bus);
            start(Box::new(move || cpu.run(&bus)));
        }
        let service = self.service;
        start(Box::new(move || service.run()));
        started.wait();
        lock_down()?;
        locked.wait();
        match ended.recv() {
            Ok(result) => result.map_err(E::from),
            Err(_) => Ok(()),
        }
    }
}

struct Report {
    sender: Sender<Result<(), Error>>,
    result: Option<Result<(), Error>>,
}

impl Drop for Report {
    fn drop(&mut self) {
        if let Some(result) = self.result.take() {
            let _ = self.sender.send(result);
        }
    }
}

fn create_vm(kvm: &Kvm) -> Result<VmFd, Error> {
    let vm = kvm
        .create_vm()
        .map_err(|error| Error::Kvm("create a machine", error))?;
    vm.set_identity_map_address(IDENTITY_MAP)
        .and_then(|()| vm.set_tss_address(TASK_STATE))
        .and_then(|()| vm.create_irq_chip())
        .and_then(|()| {
            vm.create_pit2(kvm_pit_config {
                flags: KVM_PIT_SPEAKER_DUMMY,
                ..Default::default()
            })
        })
        .map_err(|error| Error::Kvm("set up the machine", error))?;
    Ok(vm)
}

fn interrupt_line(vm: &VmFd, line: u32) -> Result<EventFd, Error> {
    let event = EventFd::new(EFD_NONBLOCK | EFD_CLOEXEC)?;
    vm.register_irqfd(&event, line)
        .map_err(|error| Error::Kvm("connect an interrupt", error))?;
    Ok(event)
}
