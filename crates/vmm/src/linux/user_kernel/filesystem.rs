use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use rustix::mount::MountFlags;

use super::super::layout::Layout;
use super::super::mounts::{
    DEVICE as DEVICE_FLAGS, SAFE, attach, detach_from_host, expose, freeze, switch_root,
};
use super::super::shape::Shape;
use super::super::{ROOTFS, Role};

pub(super) const KERNEL: &str = "/kernel";
pub(super) const ROOT_IMAGE: &str = "/rootfs";
pub(super) const WORKSPACE: &str = "/workspace";
pub(super) const DEVICE: &str = "/channel";
pub(super) const MEMORY: &str = "/memory";
const SPARE_MEMORY_MIB: u32 = 16;

pub(super) fn enter(layout: &Layout, role: Role, shape: &Shape) -> anyhow::Result<()> {
    detach_from_host()?;
    let root = layout.empty_root(role);
    let inside = |path: &str| root.join(path.trim_start_matches('/'));
    attach("tmpfs", &root, SAFE, "size=1m,mode=0755")?;

    let sealed = SAFE | MountFlags::RDONLY;
    let data = sealed | MountFlags::NOEXEC;
    expose(&layout.asset(super::KERNEL), &inside(KERNEL), sealed)?;
    expose(&layout.asset(ROOTFS), &inside(ROOT_IMAGE), data)?;
    let access = match role {
        Role::Sandbox | Role::Template => SAFE | MountFlags::NOEXEC,
        Role::Export => data,
    };
    expose(&layout.workspace(), &inside(WORKSPACE), access)?;
    expose(
        &layout.device(role),
        &inside(DEVICE),
        SAFE | MountFlags::NOEXEC,
    )?;

    fs::create_dir(inside("/dev"))?;
    for device in ["null", "random"] {
        let path = Path::new("/dev").join(device);
        expose(&path, &inside("/dev").join(device), DEVICE_FLAGS)?;
    }
    fs::create_dir_all(inside("/proc/self"))?;
    fs::write(inside("/proc/cpuinfo"), first_cpu()?)?;
    symlink(KERNEL, inside("/proc/self/exe"))?;

    fs::create_dir(inside(MEMORY))?;
    let size = shape.memory_mib.saturating_add(SPARE_MEMORY_MIB);
    let options = format!("size={size}m,nr_inodes=1024,mode=1777");
    attach("tmpfs", &inside(MEMORY), SAFE, &options)?;
    freeze(&root, SAFE)?;
    switch_root(&root)
}

fn first_cpu() -> std::io::Result<String> {
    let processors = fs::read_to_string("/proc/cpuinfo")?;
    let first = processors.split("\n\n").next().unwrap_or_default();
    Ok(format!("{first}\n"))
}
