use std::ffi::CString;
use std::fs::{self, File};
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, bail};
use rustix::mount::{
    MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_change,
    mount_remount, unmount,
};
use rustix::process::{chdir, pivot_root};

pub(super) const SAFE: MountFlags = MountFlags::NOSUID.union(MountFlags::NODEV);
pub(super) const DEVICE: MountFlags = MountFlags::NOSUID.union(MountFlags::NOEXEC);

pub(super) fn detach_from_host() -> anyhow::Result<()> {
    mount_change(
        "/",
        MountPropagationFlags::PRIVATE | MountPropagationFlags::REC,
    )
    .context("cannot detach from host mounts")
}

pub(super) fn switch_root(root: &Path) -> anyhow::Result<()> {
    chdir(root)?;
    pivot_root(".", ".").context("cannot switch to the sandbox root")?;
    unmount(".", UnmountFlags::DETACH).context("cannot detach the host root")?;
    Ok(chdir("/")?)
}

pub(super) fn attach(
    kind: &str,
    target: &Path,
    flags: MountFlags,
    options: &str,
) -> anyhow::Result<()> {
    let options = CString::new(options)?;
    mount(kind, target, kind, flags, options.as_c_str())
        .with_context(|| format!("cannot mount {kind}"))
}

pub(super) fn attach_image(
    image: &Path,
    target: &Path,
    kind: &str,
    options: &str,
) -> anyhow::Result<()> {
    let status = Command::new("mount")
        .args(["-t", kind, "-o", options])
        .args([image, target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .context("cannot run mount")?;
    if !status.success() {
        bail!("cannot mount the {kind} image: {status}");
    }
    Ok(())
}

pub(super) fn expose(source: &Path, target: &Path, flags: MountFlags) -> anyhow::Result<()> {
    let what = || format!("cannot expose {}", source.display());
    if source.is_dir() {
        fs::create_dir_all(target)?;
    } else if !target.exists() {
        File::create_new(target)?;
    }
    mount_bind(source, target).with_context(what)?;
    mount_remount(target, MountFlags::BIND | flags, c"").with_context(what)
}

pub(super) fn freeze(target: &Path, flags: MountFlags) -> anyhow::Result<()> {
    let read_only = MountFlags::BIND | MountFlags::RDONLY;
    Ok(mount_remount(target, read_only | flags, c"")?)
}
