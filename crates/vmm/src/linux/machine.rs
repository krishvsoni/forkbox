use std::fs::{self, File, Permissions};
use std::os::unix::fs::{PermissionsExt, chown};
use std::process::Stdio;

use anyhow::{Context, bail};
use clap::Args;
use forkbox_protocol::microvm::{
    EXPORT_MODE, MEMORY_VARIABLE, MODE_VARIABLE, OPEN_FILES_VARIABLE, PIDS_VARIABLE, SANDBOX_MODE,
    TMP_VARIABLE,
};
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use super::Role;
use super::layout::Layout;

const KERNEL: &str = "vmlinux";
const ROOTFS: &str = "rootfs.squashfs";
const WORKSPACE: &str = "workspace.ext4";
const GUEST_OWNER: &str = "10001:10001";
const GUEST_CID: u32 = 3;

#[derive(Args)]
pub(crate) struct Shape {
    #[arg(long)]
    cpus: u32,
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

pub(crate) async fn boot(layout: &Layout, role: Role, shape: &Shape) -> anyhow::Result<Child> {
    if role == Role::Sandbox {
        format_workspace(layout, shape).await?;
    }
    prepare_jail(layout, role, shape)?;
    let user = layout.jail_user().to_string();
    let console = std::env::var_os("FORKBOX_CONSOLE").is_some();
    let output = || {
        if console {
            Stdio::from(std::io::stderr())
        } else {
            Stdio::null()
        }
    };
    Command::new(layout.binary("jailer"))
        .args(["--id", &layout.machine_id(role)])
        .arg("--exec-file")
        .arg(layout.binary("firecracker"))
        .args(["--uid", &user, "--gid", &user])
        .arg("--chroot-base-dir")
        .arg(layout.jail_base())
        .args(["--resource-limit", "no-file=1024"])
        .args(["--", "--no-api", "--config-file", "vm.json"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(output())
        .stderr(output())
        .kill_on_drop(true)
        .spawn()
        .context("cannot start the jailer")
}

async fn format_workspace(layout: &Layout, shape: &Shape) -> anyhow::Result<()> {
    let sandboxes = layout.root_of_sandboxes();
    fs::create_dir_all(&sandboxes)?;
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

fn prepare_jail(layout: &Layout, role: Role, shape: &Shape) -> anyhow::Result<()> {
    let chroot = layout.chroot(role);
    fs::create_dir_all(&chroot)?;
    for name in [KERNEL, ROOTFS] {
        let asset = layout.asset(name);
        fs::hard_link(&asset, chroot.join(name))
            .with_context(|| format!("cannot link {}", asset.display()))?;
    }
    let user = layout.jail_user();
    let disk = layout.workspace();
    chown(&disk, Some(user), Some(user))?;
    let mode = if role == Role::Sandbox { 0o600 } else { 0o400 };
    fs::set_permissions(&disk, Permissions::from_mode(mode))?;
    fs::hard_link(&disk, chroot.join(WORKSPACE))?;
    let config = chroot.join("vm.json");
    fs::write(&config, describe(role, shape).to_string())?;
    fs::set_permissions(&config, Permissions::from_mode(0o444))?;
    chown(&chroot, Some(user), Some(user))?;
    Ok(())
}

fn describe(role: Role, shape: &Shape) -> Value {
    let mode = match role {
        Role::Sandbox => SANDBOX_MODE,
        Role::Export => EXPORT_MODE,
    };
    let console = if std::env::var_os("FORKBOX_CONSOLE").is_some() {
        "console=ttyS0"
    } else {
        "8250.nr_uarts=0 quiet"
    };
    let boot_args = format!(
        "{console} reboot=k panic=1 pci=off rootfstype=squashfs init=/usr/local/bin/forkbox-guest \
         {MODE_VARIABLE}={mode} {PIDS_VARIABLE}={} {OPEN_FILES_VARIABLE}={} {MEMORY_VARIABLE}={} \
         {TMP_VARIABLE}={}",
        shape.pids, shape.open_files, shape.memory_mib, shape.tmp_mib
    );
    json!({
        "boot-source": { "kernel_image_path": KERNEL, "boot_args": boot_args },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": ROOTFS,
                "is_root_device": true,
                "is_read_only": true
            },
            {
                "drive_id": "workspace",
                "path_on_host": WORKSPACE,
                "is_root_device": false,
                "is_read_only": role == Role::Export
            }
        ],
        "machine-config": { "vcpu_count": shape.cpus, "mem_size_mib": shape.memory_mib },
        "vsock": { "guest_cid": GUEST_CID, "uds_path": "v.sock" },
        "entropy": {}
    })
}
