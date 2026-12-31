use std::fs;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use forkbox_protocol::microvm::{
    CONTROL_PORT, EGRESS_PORT, EXPORT_MODE, EXPORT_PORT, IMPORT_PORT, MEMORY_VARIABLE,
    MODE_VARIABLE, OPEN_FILES_VARIABLE, PIDS_VARIABLE, SANDBOX_MODE, TMP_VARIABLE,
};
use rustix::io::Errno;
use rustix::mount::{MountFlags, mount};
use rustix::process::{Resource, Rlimit, WaitOptions, setrlimit, wait};
use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockListener, VsockStream};

use super::{GuestError, WORKSPACE};

const AGENT: &str = "/usr/local/bin/forkbox-guest";
const AGENT_USER: u32 = 10001;
const CGROUP: &str = "/cgroup";
const AGENT_CGROUP: &str = "/cgroup/agent";
const KERNEL_RESERVE_MIB: u64 = 256;
const REAP_INTERVAL: Duration = Duration::from_millis(50);

pub(super) fn boot() -> Result<(), GuestError> {
    let safe = MountFlags::NOSUID | MountFlags::NODEV;
    attach(
        "proc",
        "/proc",
        "proc",
        safe | MountFlags::NOEXEC,
        "hidepid=0",
    )?;
    match attach("dev", "/dev", "devtmpfs", MountFlags::NOSUID, "mode=0755") {
        Ok(()) | Err(Errno::BUSY) => {}
        Err(error) => return Err(std::io::Error::from(error).into()),
    }
    let tmp = format!("size={}m,mode=1777", number(TMP_VARIABLE)?);
    attach("tmp", "/tmp", "tmpfs", safe | MountFlags::NOEXEC, &tmp)?;
    limit_resources()?;

    let mode = std::env::var(MODE_VARIABLE).map_err(|_| GuestError::Usage)?;
    let services: &[(u32, &str)] = match mode.as_str() {
        SANDBOX_MODE => {
            attach("/dev/vdb", WORKSPACE, "ext4", safe, "")?;
            if !Command::new("/sbin/ip")
                .args(["link", "set", "lo", "up"])
                .status()?
                .success()
            {
                return Err(GuestError::Boot("cannot start loopback"));
            }
            &[
                (IMPORT_PORT, "import"),
                (EGRESS_PORT, "egress"),
                (CONTROL_PORT, "control"),
            ]
        }
        EXPORT_MODE => {
            let flags = safe | MountFlags::NOEXEC | MountFlags::RDONLY;
            attach("/dev/vdb", WORKSPACE, "ext4", flags, "")?;
            &[(EXPORT_PORT, "export")]
        }
        _ => return Err(GuestError::Usage),
    };
    for (port, agent) in services {
        let listener = VsockListener::bind_with_cid_port(VMADDR_CID_ANY, *port)?;
        thread::spawn(move || serve(&listener, agent));
    }
    loop {
        if !matches!(wait(WaitOptions::empty()), Ok(Some(_))) {
            thread::sleep(REAP_INTERVAL);
        }
    }
}

pub(super) fn enter(agent: &str) -> Result<(), GuestError> {
    fs::write(format!("{AGENT_CGROUP}/cgroup.procs"), "0")?;
    let error = Command::new(AGENT)
        .arg(agent)
        .env_clear()
        .current_dir("/")
        .gid(AGENT_USER)
        .uid(AGENT_USER)
        .exec();
    Err(error.into())
}

fn serve(listener: &VsockListener, agent: &str) {
    for stream in listener.incoming().flatten() {
        let from_host = stream
            .peer_addr()
            .is_ok_and(|address| address.cid() == VMADDR_CID_HOST);
        if !from_host || start(&stream, agent).is_err() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

fn start(stream: &VsockStream, agent: &str) -> std::io::Result<()> {
    let input = stream.as_fd().try_clone_to_owned()?;
    let output = stream.as_fd().try_clone_to_owned()?;
    Command::new(AGENT)
        .args(["enter", agent])
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::inherit())
        .spawn()
        .map(|_| ())
}

fn limit_resources() -> Result<(), GuestError> {
    let safe = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
    attach("cgroup", CGROUP, "cgroup2", safe, "")?;
    fs::write(format!("{CGROUP}/cgroup.subtree_control"), "+memory +pids")?;
    fs::create_dir(AGENT_CGROUP)?;
    let memory = number(MEMORY_VARIABLE)?.saturating_sub(KERNEL_RESERVE_MIB) << 20;
    fs::write(format!("{AGENT_CGROUP}/memory.max"), memory.to_string())?;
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
