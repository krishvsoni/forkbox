use std::fs;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use forkbox_confine::capabilities::clear_bounding_set;
use forkbox_protocol::egress::{GUEST_TLS_PORT, PORT_SETTING};
use forkbox_protocol::sandbox::{
    CONTAINER_WALL, CONTROL_PORT, DISK_VARIABLE, EGRESS_PORT, EXPORT_MODE, EXPORT_PORT,
    IMPORT_PORT, MEMORY_VARIABLE, MODE_VARIABLE, OPEN_FILES_VARIABLE, PIDS_VARIABLE, SANDBOX_MODE,
    TEMPLATE_MODE, TMP_VARIABLE, WALL_VARIABLE,
};
use rustix::io::Errno;
use rustix::mount::{
    MountFlags, UnmountFlags, mount, mount_bind, mount_move, mount_remount, unmount,
};
use rustix::process::{Resource, Rlimit, WaitOptions, setrlimit, wait};
use rustix::thread::set_no_new_privs;
use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockListener, VsockStream};

use super::{GuestError, WORKSPACE, agent, container, renewal};

const SAFE: MountFlags = MountFlags::NOSUID.union(MountFlags::NODEV);
const AGENT_USER: u32 = 10001;
const CGROUP: &str = "/cgroup";
const AGENT_CGROUP: &str = "/cgroup/agent";
const TMP_INODES: u32 = 65536;
const DEVICES: [&str; 5] = ["null", "zero", "full", "random", "urandom"];
const DEVICE_LINKS: [(&str, &str); 4] = [
    ("/proc/self/fd", "fd"),
    ("/proc/self/fd/0", "stdin"),
    ("/proc/self/fd/1", "stdout"),
    ("/proc/self/fd/2", "stderr"),
];
const KERNEL_RESERVE_MIB: u64 = 256;
const REAP_INTERVAL: Duration = Duration::from_millis(50);

pub(super) fn boot() -> Result<(), GuestError> {
    let mode = std::env::var(MODE_VARIABLE).map_err(|_| GuestError::Usage)?;
    let services: &'static [(u32, &str)] = match mode.as_str() {
        SANDBOX_MODE | TEMPLATE_MODE => &[
            (IMPORT_PORT, "import"),
            (EGRESS_PORT, "egress"),
            (CONTROL_PORT, "control"),
        ],
        EXPORT_MODE => &[(EXPORT_PORT, "export")],
        _ => return Err(GuestError::Usage),
    };
    if std::env::var(WALL_VARIABLE).is_ok_and(|wall| wall == CONTAINER_WALL) {
        if mode == SANDBOX_MODE {
            renewal::identify()?;
        }
        container::serve(services)?;
    } else {
        start_machine(&mode, services)?;
    }
    loop {
        if !matches!(wait(WaitOptions::empty()), Ok(Some(_))) {
            thread::sleep(REAP_INTERVAL);
        }
    }
}

fn start_machine(mode: &str, services: &'static [(u32, &str)]) -> Result<(), GuestError> {
    prepare_kernel(mode)?;
    let owner = if mode == TEMPLATE_MODE {
        renewal::warm_up()?;
        Some(renewal::wait_for_owner()?)
    } else {
        None
    };
    prepare_files(mode)?;
    for (port, role) in services {
        let listener = VsockListener::bind_with_cid_port(VMADDR_CID_ANY, *port)?;
        thread::spawn(move || serve(&listener, role));
    }
    owner.map_or(Ok(()), renewal::confirm)
}

fn prepare_kernel(mode: &str) -> Result<(), GuestError> {
    let options = SAFE | MountFlags::NOEXEC;
    if mode != EXPORT_MODE {
        attach("proc", "/proc", "proc", options, "")?;
        fs::write(PORT_SETTING, GUEST_TLS_PORT.to_string())?;
        unmount("/proc", UnmountFlags::empty())?;
    }
    attach("proc", "/proc", "proc", options, "subset=pid")?;
    match attach("dev", "/dev", "devtmpfs", MountFlags::NOSUID, "mode=0755") {
        Ok(()) | Err(Errno::BUSY) => {}
        Err(error) => return Err(std::io::Error::from(error).into()),
    }
    if mode != EXPORT_MODE {
        let loopback = Command::new("/sbin/ip")
            .args(["link", "set", "lo", "up"])
            .status()?;
        if !loopback.success() {
            return Err(GuestError::Boot("cannot start loopback"));
        }
    }
    limit_resources()
}

fn prepare_files(mode: &str) -> Result<(), GuestError> {
    let disk = std::env::var(DISK_VARIABLE).map_err(|_| GuestError::Usage)?;
    if mode == EXPORT_MODE {
        let flags = SAFE | MountFlags::NOEXEC | MountFlags::RDONLY;
        attach(&disk, WORKSPACE, "ext4", flags, "")?;
        return hide_devices();
    }
    attach(&disk, WORKSPACE, "ext4", SAFE, "")?;
    hide_devices()?;
    let tmp = format!(
        "size={}m,nr_inodes={TMP_INODES},mode=1777",
        number(TMP_VARIABLE)?
    );
    attach("tmp", "/tmp", "tmpfs", SAFE | MountFlags::NOEXEC, &tmp)?;
    let run = format!("size=1m,mode=0755,uid={AGENT_USER},gid={AGENT_USER}");
    attach("run", "/run", "tmpfs", SAFE | MountFlags::NOEXEC, &run)?;
    renewal::name_machine(&renewal::identify()?)
}

fn hide_devices() -> Result<(), GuestError> {
    let kept = Path::new("/tmp");
    let flags = MountFlags::NOSUID | MountFlags::NOEXEC;
    attach("dev", "/tmp", "tmpfs", flags, "size=64k,mode=0755")?;
    for name in DEVICES {
        let device = kept.join(name);
        fs::File::create_new(&device)?;
        mount_bind(Path::new("/dev").join(name), &device)?;
    }
    for (target, link) in DEVICE_LINKS {
        symlink(target, kept.join(link))?;
    }
    mount_remount(kept, MountFlags::BIND | MountFlags::RDONLY | flags, c"")?;
    Ok(mount_move(kept, "/dev")?)
}

fn user_for(role: &str) -> Result<u32, GuestError> {
    if role != "export" {
        return Ok(AGENT_USER);
    }
    let owner = fs::metadata(WORKSPACE)?.uid();
    Ok(if owner == 0 { AGENT_USER } else { owner })
}

pub(super) fn enter(role: &str) -> Result<(), GuestError> {
    let user = user_for(role)?;
    fs::write(format!("{AGENT_CGROUP}/cgroup.procs"), "0")?;
    clear_bounding_set()?;
    set_no_new_privs(true)?;
    let error = agent()?
        .arg(role)
        .env_clear()
        .current_dir("/")
        .gid(user)
        .uid(user)
        .exec();
    Err(error.into())
}

fn serve(listener: &VsockListener, role: &str) {
    for stream in listener.incoming().flatten() {
        let from_host = stream
            .peer_addr()
            .is_ok_and(|address| address.cid() == VMADDR_CID_HOST);
        if !from_host || start(&stream, role).is_err() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn start(stream: &VsockStream, role: &str) -> std::io::Result<()> {
    let input = stream.as_fd().try_clone_to_owned()?;
    let output = stream.as_fd().try_clone_to_owned()?;
    agent()?
        .args(["enter", role])
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::inherit())
        .spawn()
        .map(|_| ())
}

fn limit_resources() -> Result<(), GuestError> {
    attach("cgroup", CGROUP, "cgroup2", SAFE | MountFlags::NOEXEC, "")?;
    fs::write(format!("{CGROUP}/cgroup.subtree_control"), "+memory +pids")?;
    fs::create_dir(AGENT_CGROUP)?;
    let memory = number(MEMORY_VARIABLE)?.saturating_sub(KERNEL_RESERVE_MIB) << 20;
    fs::write(format!("{AGENT_CGROUP}/memory.max"), memory.to_string())?;
    let swap = Path::new(AGENT_CGROUP).join("memory.swap.max");
    if swap.exists() {
        fs::write(swap, "0")?;
    }
    let pids = number(PIDS_VARIABLE)?;
    fs::write(format!("{AGENT_CGROUP}/pids.max"), pids.to_string())?;
    let cap = |resource, value| {
        let limit = Rlimit {
            current: Some(value),
            maximum: Some(value),
        };
        setrlimit(resource, limit).map_err(std::io::Error::from)
    };
    cap(Resource::Nofile, number(OPEN_FILES_VARIABLE)?)?;
    cap(Resource::Core, 0)?;
    Ok(())
}

fn attach(
    source: &str,
    target: &str,
    kind: &str,
    flags: MountFlags,
    options: &str,
) -> Result<(), Errno> {
    let options = std::ffi::CString::new(options).map_err(|_| Errno::INVAL)?;
    mount(source, target, kind, flags, options.as_c_str())
}

fn number(variable: &str) -> Result<u64, GuestError> {
    std::env::var(variable)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or(GuestError::Usage)
}
