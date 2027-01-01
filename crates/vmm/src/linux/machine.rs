use std::fs::File;
use std::os::unix::net::UnixListener;

use anyhow::Context;
use forkbox_hypervisor::{Disk, Machine, MachineConfig, Start, close_inherited};
use forkbox_protocol::sandbox::DISK_VARIABLE;

use super::cgroup::Cgroup;
use super::layout::Layout;
use super::shape::Shape;
use super::{CONSOLE_VARIABLE, ROOTFS, Role, jail, snapshots};

pub(crate) const KERNEL: &str = "vmlinux";

pub(crate) fn check(layout: &Layout) -> anyhow::Result<()> {
    Cgroup::check()?;
    File::options()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .context("KVM is not available")?;
    layout.require_asset(KERNEL)?;
    layout.require_asset(ROOTFS)
}

pub(crate) fn become_machine(
    layout: &Layout,
    role: Role,
    shape: &Shape,
    snapshot: Option<&str>,
) -> anyhow::Result<()> {
    close_inherited()?;
    layout.cgroup(role).join()?;
    let console = std::env::var_os(CONSOLE_VARIABLE).is_some();
    let open = |name: &str| {
        let path = layout.asset(name);
        File::open(&path).with_context(|| format!("cannot open {}", path.display()))
    };
    let read_only = role == Role::Export;
    let workspace = File::options()
        .read(true)
        .write(!read_only)
        .open(match role {
            Role::Template => layout.blank_disk(),
            Role::Sandbox | Role::Export => layout.workspace(),
        })
        .context("cannot open the workspace disk")?;
    let disk_size = workspace.metadata()?.len();
    let channel = UnixListener::bind(layout.socket(role)).context("cannot open the channel")?;
    let start = match snapshot {
        Some(name) if role == Role::Sandbox => Start::Restore(snapshots::open(layout, name)?),
        _ => Start::Boot {
            kernel: open(KERNEL)?,
            command_line: command_line(role, shape, console),
        },
    };
    let machine = Machine::build(MachineConfig {
        cpus: shape.cpus,
        memory_mib: shape.memory_mib,
        start,
        disks: vec![
            Disk {
                file: open(ROOTFS)?,
                read_only: true,
            },
            Disk {
                file: workspace,
                read_only,
            },
        ],
        channel,
        console,
    })?;
    if role == Role::Template {
        let target = snapshots::create(layout, snapshot.context("a template needs a name")?)?;
        let largest = disk_size.max(u64::from(shape.memory_mib) << 20);
        jail::enter(&layout.empty_root(role), layout.jail_user(), largest)?;
        return Ok(machine.capture(|| Ok(snapshots::wait_for_order()?), &target)?);
    }
    jail::enter(&layout.empty_root(role), layout.jail_user(), disk_size)?;
    machine.run(jail::seal)
}

fn command_line(role: Role, shape: &Shape, console: bool) -> String {
    let output = if console {
        "console=ttyS0"
    } else {
        "console=ttynull 8250.nr_uarts=0 quiet"
    };
    let boot = shape.boot_arguments(role).join(" ");
    format!("{output} reboot=k panic=1 root=/dev/vda {DISK_VARIABLE}=/dev/vdb {boot}")
}
