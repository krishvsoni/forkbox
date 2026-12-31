use std::fs::{self, File, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::process::Stdio;

use anyhow::{Context, bail};
use clap::Args;
use forkbox_hypervisor::{Disk, Machine, MachineConfig, close_inherited};
use forkbox_protocol::microvm::{
    EXPORT_MODE, MEMORY_VARIABLE, MODE_VARIABLE, OPEN_FILES_VARIABLE, PIDS_VARIABLE, SANDBOX_MODE,
    TMP_VARIABLE,
};
use tokio::process::{Child, Command};

use super::layout::Layout;
use super::{Role, jail};

const KERNEL: &str = "vmlinux";
const ROOTFS: &str = "rootfs.squashfs";
const GUEST_OWNER: &str = "10001:10001";
const CONSOLE_VARIABLE: &str = "FORKBOX_CONSOLE";

#[derive(Args)]
pub(crate) struct Shape {
    #[arg(long)]
    cpus: u8,
    #[arg(long)]
    memory_mib: u32,
    #[arg(long)]
    pids: u32,
    #[arg(long)]
    open_files: u32,
    #[arg(long)]
    workspace_mib: u32,
    #[arg(long)]
    workspace_inodes: u32,
    #[arg(long)]
    tmp_mib: u32,
    #[arg(long)]
    pub(crate) lifetime_secs: u64,
}

pub(crate) async fn prepare(layout: &Layout, role: Role, shape: &Shape) -> anyhow::Result<()> {
    if role == Role::Sandbox {
        format_workspace(layout, shape).await?;
    }
    fs::create_dir_all(layout.jail_base())?;
    fs::set_permissions(layout.jail_base(), Permissions::from_mode(0o700))?;
    fs::create_dir(layout.jail(role)).context("machine already exists")?;
    fs::create_dir(layout.empty_root(role))?;
    Ok(())
}

pub(crate) fn spawn() -> anyhow::Result<Child> {
    let arguments = std::env::args_os().skip(1).map(|argument| {
        if argument == "run" {
            super::MACHINE.into()
        } else {
            argument
        }
    });
    let mut command = Command::new(std::env::current_exe()?);
    command.args(arguments).env_clear();
    if let Some(value) = std::env::var_os(CONSOLE_VARIABLE) {
        command.env(CONSOLE_VARIABLE, value);
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("cannot start the machine")
}

pub(crate) fn become_machine(layout: &Layout, role: Role, shape: &Shape) -> anyhow::Result<()> {
    close_inherited()?;
    let console = std::env::var_os(CONSOLE_VARIABLE).is_some();
    let open = |name: &str| {
        let path = layout.asset(name);
        File::open(&path).with_context(|| format!("cannot open {}", path.display()))
    };
    let read_only = role == Role::Export;
    let workspace = File::options()
        .read(true)
        .write(!read_only)
        .open(layout.workspace())
        .context("cannot open the workspace disk")?;
    let disk_size = workspace.metadata()?.len();
    let channel = UnixListener::bind(layout.socket(role)).context("cannot open the channel")?;
    let machine = Machine::build(MachineConfig {
        cpus: shape.cpus,
        memory_mib: shape.memory_mib,
        kernel: open(KERNEL)?,
        command_line: command_line(role, shape, console),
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
    jail::enter(&layout.empty_root(role), layout.jail_user(), disk_size)?;
    machine.run(jail::seal)
}

async fn format_workspace(layout: &Layout, shape: &Shape) -> anyhow::Result<()> {
    fs::create_dir_all(layout.root_of_sandboxes())?;
    fs::create_dir(layout.state()).context("sandbox already exists")?;
    fs::set_permissions(layout.state(), Permissions::from_mode(0o700))?;
    let disk = layout.workspace();
    File::create_new(&disk)?.set_len(u64::from(shape.workspace_mib) << 20)?;
    let status = Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-m", "0"])
        .args(["-O", "^has_journal"])
        .args(["-N", &shape.workspace_inodes.to_string()])
        .args(["-E", &format!("root_owner={GUEST_OWNER}")])
        .arg(&disk)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .await
        .context("cannot run mke2fs")?;
    if !status.success() {
        bail!("mke2fs failed with {status}");
    }
    Ok(())
}

fn command_line(role: Role, shape: &Shape, console: bool) -> String {
    let mode = match role {
        Role::Sandbox => SANDBOX_MODE,
        Role::Export => EXPORT_MODE,
    };
    let output = if console {
        "console=ttyS0"
    } else {
        "console=ttynull 8250.nr_uarts=0 quiet"
    };
    format!(
        "{output} reboot=k panic=1 root=/dev/vda ro rootfstype=squashfs \
         init=/usr/local/bin/forkbox-guest {MODE_VARIABLE}={mode} {PIDS_VARIABLE}={} \
         {OPEN_FILES_VARIABLE}={} {MEMORY_VARIABLE}={} {TMP_VARIABLE}={}",
        shape.pids, shape.open_files, shape.memory_mib, shape.tmp_mib
    )
}
