mod filesystem;

use std::fs::OpenOptions;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use forkbox_confine::workload;
use forkbox_hypervisor::close_inherited;
use forkbox_protocol::egress::{GUEST_TLS_PORT, PORT_SETTING};
use forkbox_protocol::sandbox::{CONTAINER_WALL, MODE_VARIABLE, WALL_VARIABLE};
use rustix::process::{Signal, set_parent_process_death_signal};

use super::cgroup::Cgroup;
use super::layout::Layout;
use super::shape::Shape;
use super::{CONSOLE_VARIABLE, ROOTFS, Role, Wall, leave_host, privileges, witness};

const HOST_AGENT: &str = "forkbox-guest";
const PROCESS_AGENT: &str = "/forkbox-guest";
const CONTAINER_AGENT: &str = "/usr/local/bin/forkbox-guest";

pub(crate) fn check(layout: &Layout, wall: Wall) -> anyhow::Result<()> {
    Cgroup::check()?;
    OpenOptions::new()
        .read(true)
        .open("/dev/loop-control")
        .context("loop devices are not available")?;
    layout.require_asset(match wall {
        Wall::Process => HOST_AGENT,
        _ => ROOTFS,
    })
}

pub(crate) fn become_container(layout: &Layout, role: Role) -> anyhow::Result<()> {
    close_inherited()?;
    set_parent_process_death_signal(Some(Signal::KILL))?;
    let channel = UnixListener::bind(layout.socket(role)).context("cannot open the channel")?;
    layout.cgroup(role).join()?;
    let (near, far) = UnixStream::pair()?;
    let input = Stdio::from(OwnedFd::from(channel));
    let mut container = leave_host(input, Stdio::from(OwnedFd::from(far)))?;
    if let Some(listener) = witness::receive(&near)? {
        witness::count_refusals(listener, &layout.refusals(role))?;
    }
    let status = container.wait()?;
    if !status.success() {
        bail!("container ended with {status}");
    }
    Ok(())
}

pub(crate) fn become_contained(
    layout: &Layout,
    wall: Wall,
    role: Role,
    shape: &Shape,
) -> anyhow::Result<()> {
    if std::process::id() != 1 {
        bail!("only the first process of a container may enter it");
    }
    set_parent_process_death_signal(Some(Signal::KILL))?;
    rustix::system::sethostname(layout.id().as_bytes())?;
    std::fs::write(PORT_SETTING, GUEST_TLS_PORT.to_string())
        .context("cannot open the proxy port")?;
    filesystem::enter(layout, wall, role, shape)?;
    if role == Role::Sandbox {
        let loopback = Command::new("/sbin/ip")
            .args(["link", "set", "lo", "up"])
            .stdin(Stdio::null())
            .status()
            .context("cannot run ip")?;
        if !loopback.success() {
            bail!("cannot start loopback");
        }
    }
    let console = std::env::var_os(CONSOLE_VARIABLE).is_some();
    let mut agent = Command::new(match wall {
        Wall::Process => PROCESS_AGENT,
        _ => CONTAINER_AGENT,
    });
    agent
        .env_clear()
        .env(WALL_VARIABLE, CONTAINER_WALL)
        .env(MODE_VARIABLE, role.name())
        .current_dir("/")
        .stdout(Stdio::null())
        .stderr(if console {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
    privileges::drop_all(layout.jail_user(), shape.open_files)?;
    if let Some(listener) = workload::install_watched()? {
        witness::hand_over(std::io::stdout(), &listener)?;
    }
    Err(agent.exec()).context("cannot start the guest agent")
}
