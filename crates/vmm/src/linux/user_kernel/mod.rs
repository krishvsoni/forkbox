mod filesystem;
mod filter;

use std::fs;
use std::os::unix::fs::chown;
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use forkbox_hypervisor::{close_inherited, serve_channel};
use forkbox_protocol::sandbox::DISK_VARIABLE;
use rustix::process::{Signal, set_parent_process_death_signal};

use super::cgroup::Cgroup;
use super::layout::Layout;
use super::shape::Shape;
use super::{CONSOLE_VARIABLE, ROOTFS, Role, jail, leave_host, privileges};

const KERNEL: &str = "user-kernel";
const TRACE_SCOPE: &str = "/proc/sys/kernel/yama/ptrace_scope";
const OWN_CHILDREN: u8 = 1;
const VSOCK: u32 = 19;
const MAX_OPEN_FILES: u32 = 4096;

pub(crate) fn check(layout: &Layout) -> anyhow::Result<()> {
    Cgroup::check()?;
    let scope = fs::read_to_string(TRACE_SCOPE).unwrap_or_default();
    if scope.trim().parse().unwrap_or(0) > OWN_CHILDREN {
        bail!("this machine does not let a process trace its own children");
    }
    layout.require_asset(KERNEL)?;
    layout.require_asset(ROOTFS)
}

pub(crate) fn become_host(layout: &Layout, role: Role) -> anyhow::Result<()> {
    close_inherited()?;
    let channel = UnixListener::bind(layout.socket(role)).context("cannot open the channel")?;
    let device = UnixListener::bind(layout.device(role)).context("cannot open the device")?;
    let user = Some(layout.jail_user());
    chown(layout.device(role), user, user)?;
    layout.cgroup(role).join()?;
    leave_host(Stdio::null(), Stdio::null())?;
    jail::enter(&layout.empty_root(role), layout.jail_user(), 0)?;
    serve_channel(device, channel, jail::seal)
}

pub(crate) fn become_kernel(layout: &Layout, role: Role, shape: &Shape) -> anyhow::Result<()> {
    if std::process::id() != 1 {
        bail!("only the first process of a sandbox may become its kernel");
    }
    set_parent_process_death_signal(Some(Signal::KILL))?;
    filesystem::enter(layout, role, shape)?;
    let console = std::env::var_os(CONSOLE_VARIABLE).is_some();
    let output = || {
        if console {
            Stdio::inherit()
        } else {
            Stdio::null()
        }
    };
    let mut kernel = Command::new(filesystem::KERNEL);
    kernel
        .env_clear()
        .env("TMPDIR", filesystem::MEMORY)
        .args(arguments(role, shape, console))
        .stdin(Stdio::null())
        .stdout(output())
        .stderr(output());
    privileges::drop_all(layout.jail_user(), MAX_OPEN_FILES)?;
    filter::install()?;
    let status = kernel
        .status()
        .context("cannot start the user-space kernel")?;
    if !status.success() {
        bail!("the user-space kernel ended with {status}");
    }
    Ok(())
}

fn arguments(role: Role, shape: &Shape, console: bool) -> Vec<String> {
    let access = match role {
        Role::Sandbox | Role::Template => "",
        Role::Export => "r",
    };
    let mut arguments = vec![
        format!("mem={}M", shape.memory_mib),
        "seccomp=off".into(),
        format!("uml_dir={}/", filesystem::MEMORY),
        format!("ubd0rc={}", filesystem::ROOT_IMAGE),
        format!("ubd1{access}={}", filesystem::WORKSPACE),
        format!("virtio_uml.device={}:{VSOCK}", filesystem::DEVICE),
        "root=/dev/ubda".into(),
        "con=null".into(),
        "console=ttynull".into(),
        "ssl=null".into(),
        "panic=-1".into(),
        format!("{DISK_VARIABLE}=/dev/ubdb"),
    ];
    if !console {
        arguments.push("quiet".into());
    }
    arguments.extend(shape.boot_arguments(role));
    arguments
}
