use std::fs::{self, File, Permissions};
use std::os::unix::fs::{PermissionsExt, chown};
use std::process::Stdio;

use anyhow::{Context, bail};
use clap::Args;
use forkbox_protocol::sandbox::{
    MEMORY_VARIABLE, MODE_VARIABLE, OPEN_FILES_VARIABLE, PIDS_VARIABLE, TMP_VARIABLE,
};
use tokio::process::Command;

use super::cgroup::Limits;
use super::layout::Layout;
use super::{Role, Wall};

const GUEST_USER: u32 = 10001;
const ENGINE_MEMORY_MIB: u32 = 256;
const SMALLEST_MEMORY_MIB: u32 = 768;
const ENGINE_PIDS: u32 = 64;

#[derive(Args)]
pub(crate) struct Shape {
    #[arg(long)]
    pub cpus: u8,
    #[arg(long)]
    pub memory_mib: u32,
    #[arg(long)]
    pub pids: u32,
    #[arg(long)]
    pub open_files: u32,
    #[arg(long)]
    pub workspace_mib: u32,
    #[arg(long)]
    pub workspace_inodes: u32,
    #[arg(long)]
    pub tmp_mib: u32,
    #[arg(long)]
    pub lifetime_secs: u64,
}

impl Shape {
    pub(crate) fn fit(&mut self) -> anyhow::Result<()> {
        let cpus = std::thread::available_parallelism()?.get();
        self.shrink_to(host_memory_mib()?, cpus);
        Ok(())
    }

    fn shrink_to(&mut self, host_memory_mib: u64, host_cpus: usize) {
        let half = u32::try_from(host_memory_mib / 2).unwrap_or(u32::MAX);
        self.memory_mib = self.memory_mib.min(half.max(SMALLEST_MEMORY_MIB));
        self.cpus = self.cpus.min(u8::try_from(host_cpus).unwrap_or(u8::MAX));
    }

    pub(crate) fn kernel_memory_mib(&self) -> u32 {
        self.memory_mib
            .saturating_add(self.workspace_mib)
            .saturating_add(ENGINE_MEMORY_MIB)
    }

    pub(crate) fn boot_arguments(&self, role: Role) -> Vec<String> {
        vec![
            "ro".into(),
            "rootfstype=squashfs".into(),
            "init=/usr/local/bin/forkbox-guest".into(),
            format!("{MODE_VARIABLE}={}", role.name()),
            format!("{PIDS_VARIABLE}={}", self.pids),
            format!("{OPEN_FILES_VARIABLE}={}", self.open_files),
            format!("{MEMORY_VARIABLE}={}", self.memory_mib),
            format!("{TMP_VARIABLE}={}", self.tmp_mib),
        ]
    }

    fn host_limits(&self, wall: Wall) -> Limits {
        let (memory_mib, pids) = match wall {
            Wall::Process | Wall::Container => (self.memory_mib, self.pids),
            Wall::UserSpaceKernel => (
                self.kernel_memory_mib(),
                self.pids.saturating_add(ENGINE_PIDS),
            ),
            Wall::MicroVm => (self.kernel_memory_mib(), ENGINE_PIDS),
        };
        Limits {
            cpus: self.cpus,
            memory_mib,
            pids,
        }
    }
}

pub(crate) fn host_memory_mib() -> anyhow::Result<u64> {
    let memory = fs::read_to_string("/proc/meminfo").context("cannot read the memory size")?;
    let total_kib = memory
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|size| size.trim().strip_suffix(" kB")?.parse::<u64>().ok())
        .context("the memory size is unreadable")?;
    Ok(total_kib >> 10)
}

pub(crate) async fn prepare(
    layout: &Layout,
    wall: Wall,
    role: Role,
    shape: &Shape,
) -> anyhow::Result<()> {
    if role == Role::Sandbox {
        let owner = match wall {
            Wall::Process | Wall::Container => layout.jail_user(),
            Wall::UserSpaceKernel | Wall::MicroVm => GUEST_USER,
        };
        format_workspace(layout, shape, owner).await?;
    }
    if wall == Wall::UserSpaceKernel {
        let user = Some(layout.jail_user());
        chown(layout.workspace(), user, user)?;
    }
    fs::create_dir_all(layout.jail_base())?;
    fs::set_permissions(layout.jail_base(), Permissions::from_mode(0o700))?;
    fs::create_dir(layout.jail(role)).context("machine already exists")?;
    fs::create_dir(layout.empty_root(role))?;
    if role == Role::Template {
        File::create_new(layout.blank_disk())?.set_len(u64::from(shape.workspace_mib) << 20)?;
    }
    layout.cgroup(role).create(&shape.host_limits(wall))
}

async fn format_workspace(layout: &Layout, shape: &Shape, owner: u32) -> anyhow::Result<()> {
    fs::create_dir_all(layout.root_of_sandboxes())?;
    fs::create_dir(layout.state()).context("sandbox already exists")?;
    fs::set_permissions(layout.state(), Permissions::from_mode(0o700))?;
    let disk = layout.workspace();
    File::create_new(&disk)?.set_len(u64::from(shape.workspace_mib) << 20)?;
    let status = Command::new("mke2fs")
        .args(["-q", "-F", "-t", "ext4", "-m", "0"])
        .args(["-O", "^has_journal"])
        .args(["-N", &shape.workspace_inodes.to_string()])
        .args(["-E", &format!("root_owner={owner}:{owner}")])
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

#[cfg(test)]
mod tests {
    use super::Shape;

    fn asked(cpus: u8, memory_mib: u32) -> Shape {
        Shape {
            cpus,
            memory_mib,
            pids: 256,
            open_files: 1024,
            workspace_mib: 512,
            workspace_inodes: 10_000,
            tmp_mib: 64,
            lifetime_secs: 60,
        }
    }

    #[test]
    fn a_small_machine_keeps_half_of_its_memory() {
        let mut shape = asked(8, 2048);
        shape.shrink_to(3700, 4);
        assert_eq!((shape.cpus, shape.memory_mib), (4, 1850));
    }

    #[test]
    fn a_large_machine_changes_nothing() {
        let mut shape = asked(2, 2048);
        shape.shrink_to(32_000, 16);
        assert_eq!((shape.cpus, shape.memory_mib), (2, 2048));
    }
}
