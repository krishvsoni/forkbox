use std::fs::File;
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kvm_bindings::{KVM_PIT_SPEAKER_DUMMY, kvm_pit_config};
use kvm_ioctls::{Kvm, VmFd};
use rustix::event::{EventfdFlags, eventfd};
use vmm_sys_util::eventfd::{EFD_CLOEXEC, EFD_NONBLOCK, EventFd};
use vmm_sys_util::signal::{Killable, SIGRTMIN, register_signal_handler};

use crate::Error;
use crate::boot;
use crate::bus::{Bus, DEVICE_BASE, DEVICE_SIZE};
use crate::memory::GuestMemory;
use crate::serial::Serial;
use crate::snapshot::{ChipState, MachineState, Snapshot, save_memory};
use crate::vcpu::{CpuState, Vcpu};
use crate::virtio::vsock::{Service, Vsock};
use crate::virtio::{Backend, Block, Entropy, Slot};

const MAX_CPUS: u8 = 16;
const MEMORY_RANGE: std::ops::RangeInclusive<u32> = 128..=3072;
const IDENTITY_MAP: u64 = 0xfffb_c000;
const TASK_STATE: usize = 0xfffb_d000;
const SERIAL_LINE: u32 = 4;
const FIRST_DEVICE_LINE: u32 = 5;
const PAUSE_DEADLINE: Duration = Duration::from_secs(5);
const PAUSE_INTERVAL: Duration = Duration::from_millis(1);

pub struct Disk {
    pub file: File,
    pub read_only: bool,
}

pub enum Start {
    Boot { kernel: File, command_line: String },
    Restore(Snapshot),
}

pub struct MachineConfig {
    pub cpus: u8,
    pub memory_mib: u32,
    pub start: Start,
    pub disks: Vec<Disk>,
    pub channel: UnixListener,
    pub console: bool,
}

pub struct Machine {
    cpus: Vec<Vcpu>,
    bus: Arc<Bus>,
    service: Service,
    vm: VmFd,
    kvm: Kvm,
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
        let size = (config.memory_mib as usize) << 20;
        let memory = Arc::new(match &config.start {
            Start::Boot { .. } => GuestMemory::new(size)?,
            Start::Restore(snapshot) => GuestMemory::copy_on_write(&snapshot.memory, size)?,
        });
        memory.attach(&vm)?;

        let flags = EventfdFlags::NONBLOCK | EventfdFlags::CLOEXEC;
        let wake = Arc::new(eventfd(0, flags)?);
        let mut backends: Vec<Box<dyn Backend>> = Vec::new();
        for disk in config.disks {
            backends.push(Box::new(Block::new(disk.file, disk.read_only)?));
        }
        backends.push(Box::new(Entropy));
        backends.push(Box::new(Vsock::new(Arc::clone(&wake))));

        let mut devices = String::new();
        let mut slots = Vec::new();
        for (index, backend) in (0u32..).zip(backends) {
            let line = FIRST_DEVICE_LINE + index;
            slots.push(Arc::new(Slot::new(backend, interrupt_line(&vm, line)?)));
            let address = DEVICE_BASE + u64::from(index) * DEVICE_SIZE;
            devices += &format!(" virtio_mmio.device=4K@{address:#x}:{line}");
        }
        let channel = slots
            .last()
            .map(Arc::clone)
            .ok_or(Error::Shape("no devices"))?;
        let service = Service::new(
            config.channel,
            vec![wake.try_clone()?],
            Arc::clone(&memory),
            channel,
        );

        let (cpus, service): (Result<Vec<Vcpu>, Error>, Service) = match config.start {
            Start::Boot {
                kernel,
                command_line,
            } => {
                let entry = boot::load_kernel(&memory, &kernel)?;
                boot::write_tables(&memory, &(command_line + &devices))?;
                boot::describe_processors(&memory, config.cpus)?;
                let boot = |id| Vcpu::boot(&kvm, &vm, id, config.cpus, entry);
                ((0..config.cpus).map(boot).collect(), service)
            }
            Start::Restore(snapshot) => {
                let state = MachineState::load(&snapshot.state)?;
                let matches = state.cpus.len() == usize::from(config.cpus)
                    && state.devices.len() == slots.len();
                if !matches {
                    return Err(Error::Snapshot("the saved machine has another shape"));
                }
                for (slot, saved) in slots.iter().zip(state.devices) {
                    slot.lock().restore(saved)?;
                }
                let restore = |(id, cpu)| Vcpu::restore(&kvm, &vm, id, config.cpus, cpu);
                let cpus = (0..config.cpus).zip(&state.cpus).map(restore).collect();
                state.chips.restore(&vm)?;
                (cpus, service.resumed()?)
            }
        };
        let serial = if config.console {
            let line = interrupt_line(&vm, SERIAL_LINE)?;
            Some(Mutex::new(Serial::new(line)))
        } else {
            None
        };
        Ok(Self {
            cpus: cpus?,
            bus: Arc::new(Bus {
                memory,
                slots,
                serial,
            }),
            service,
            vm,
            kvm,
        })
    }

    pub fn capture(
        self,
        parked: impl FnOnce() -> Result<(), Error>,
        target: &Snapshot,
    ) -> Result<(), Error> {
        register_signal_handler(SIGRTMIN(), ignore)
            .map_err(|_| Error::Snapshot("the pause signal is not available"))?;
        let paused = Arc::new(AtomicBool::new(false));
        let kvm = Arc::new(self.kvm);
        let mut cpus = Vec::new();
        for cpu in self.cpus {
            let (kvm, bus) = (Arc::clone(&kvm), Arc::clone(&self.bus));
            let paused = Arc::clone(&paused);
            cpus.push(thread::spawn(move || {
                cpu.run_until_paused(&kvm, &bus, &paused)
            }));
        }
        thread::spawn(move || self.service.run());
        parked()?;
        paused.store(true, Ordering::Release);
        let deadline = Instant::now() + PAUSE_DEADLINE;
        while !cpus.iter().all(JoinHandle::is_finished) {
            if Instant::now() >= deadline {
                return Err(Error::Snapshot("a virtual CPU does not pause"));
            }
            for cpu in cpus.iter().filter(|cpu| !cpu.is_finished()) {
                let _ = cpu.kill(SIGRTMIN());
            }
            thread::sleep(PAUSE_INTERVAL);
        }
        let joined = |cpu: JoinHandle<Result<CpuState, Error>>| {
            cpu.join()
                .unwrap_or_else(|_| Err(Error::Cpu("thread panicked".into())))
        };
        let cpus = cpus.into_iter().map(joined).collect::<Result<_, _>>()?;
        let held: Vec<_> = self.bus.slots.iter().map(|slot| slot.lock()).collect();
        let state = MachineState {
            cpus,
            devices: held.iter().map(|transport| transport.capture()).collect(),
            chips: ChipState::capture(&self.vm)?,
        };
        save_memory(&self.bus.memory, &target.memory)?;
        state.save(&target.state)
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

extern "C" fn ignore(_: libc::c_int, _: *mut libc::siginfo_t, _: *mut libc::c_void) {}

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
