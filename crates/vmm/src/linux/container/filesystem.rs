use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

use anyhow::Context;
use forkbox_protocol::egress::HOSTS_FILE;
use forkbox_protocol::sandbox::MACHINE_ID_FILE;
use rustix::mount::MountFlags;

use super::super::layout::Layout;
use super::super::mounts::{
    DEVICE, SAFE, attach, attach_image, detach_from_host, expose, freeze, switch_root,
};
use super::super::shape::Shape;
use super::super::{ROOTFS, Role, Wall};
use super::{HOST_AGENT, PROCESS_AGENT};

const DEVICES: [&str; 5] = ["null", "zero", "full", "random", "urandom"];
const LINKS: [(&str, &str); 4] = [
    ("/proc/self/fd", "fd"),
    ("/proc/self/fd/0", "stdin"),
    ("/proc/self/fd/1", "stdout"),
    ("/proc/self/fd/2", "stderr"),
];
const PROGRAMS: [&str; 5] = ["usr", "bin", "sbin", "lib", "lib64"];
const SETTINGS: [&str; 6] = [
    "alternatives",
    "ca-certificates.conf",
    "ld.so.cache",
    "localtime",
    "nsswitch.conf",
    "ssl/certs",
];
const EMPTY: [&str; 6] = ["workspace", "proc", "tmp", "dev", "etc", "run"];

pub(super) fn enter(layout: &Layout, wall: Wall, role: Role, shape: &Shape) -> anyhow::Result<()> {
    detach_from_host()?;
    let root = layout.empty_root(role);
    if wall == Wall::Process {
        borrow_host_programs(layout, &root)?;
    } else {
        let image = layout.asset(ROOTFS);
        attach_image(&image, &root, "squashfs", "loop,ro,nosuid,nodev")?;
    }
    let access = match role {
        Role::Sandbox | Role::Template => "loop,nosuid,nodev",
        Role::Export => "loop,ro,nosuid,nodev,noexec",
    };
    attach_image(&layout.workspace(), &root.join("workspace"), "ext4", access)?;
    attach(
        "proc",
        &root.join("proc"),
        SAFE | MountFlags::NOEXEC,
        "subset=pid",
    )?;
    let tmp = format!("size={}m,nr_inodes=65536,mode=1777", shape.tmp_mib);
    attach("tmpfs", &root.join("tmp"), SAFE | MountFlags::NOEXEC, &tmp)?;
    let user = layout.jail_user();
    let run = format!("size=1m,mode=0755,uid={user},gid={user}");
    attach("tmpfs", &root.join("run"), SAFE | MountFlags::NOEXEC, &run)?;
    devices(&root.join("dev"))?;
    accounts(layout, role, &root)?;
    if wall == Wall::Process {
        freeze(&root, SAFE)?;
    }
    switch_root(&root)
}

fn borrow_host_programs(layout: &Layout, root: &Path) -> anyhow::Result<()> {
    attach("tmpfs", root, SAFE, "size=1m,mode=0755")?;
    for directory in EMPTY {
        fs::create_dir(root.join(directory))?;
    }
    let read_only = SAFE | MountFlags::RDONLY;
    let host = Path::new("/");
    for name in PROGRAMS {
        let (source, target) = (host.join(name), root.join(name));
        if let Ok(link) = fs::read_link(&source) {
            symlink(link, target)?;
        } else if source.is_dir() {
            expose(&source, &target, read_only)?;
        }
    }
    for name in SETTINGS {
        let source = host.join("etc").join(name);
        let target = root.join("etc").join(name);
        if source.exists() {
            fs::create_dir_all(target.parent().unwrap_or(root))?;
            expose(&source, &target, read_only | MountFlags::NOEXEC)?;
        }
    }
    symlink(HOSTS_FILE, root.join("etc/hosts"))?;
    symlink(MACHINE_ID_FILE, root.join("etc/machine-id"))?;
    let agent = root.join(PROCESS_AGENT.trim_start_matches('/'));
    expose(&layout.asset(HOST_AGENT), &agent, read_only)
}

fn devices(directory: &Path) -> anyhow::Result<()> {
    attach("tmpfs", directory, DEVICE, "size=64k,mode=0755")?;
    for device in DEVICES {
        let source = Path::new("/dev").join(device);
        expose(&source, &directory.join(device), DEVICE)?;
    }
    for (target, link) in LINKS {
        symlink(target, directory.join(link))?;
    }
    freeze(directory, DEVICE)
}

fn accounts(layout: &Layout, role: Role, root: &Path) -> anyhow::Result<()> {
    let user = layout.jail_user();
    let files = [
        (
            "passwd",
            format!("sandbox:x:{user}:{user}::/workspace/home:/sbin/nologin\n"),
        ),
        ("group", format!("sandbox:x:{user}:\n")),
    ];
    for (name, content) in files {
        let source = layout.jail(role).join(name);
        fs::write(&source, content)?;
        let flags = SAFE | MountFlags::NOEXEC | MountFlags::RDONLY;
        expose(&source, &root.join("etc").join(name), flags)
            .with_context(|| format!("cannot provide {name}"))?;
    }
    Ok(())
}
