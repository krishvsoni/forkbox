use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::process::{Command, Stdio};

use forkbox_protocol::sandbox::{MACHINE_ID_FILE, RENEW_PORT, RENEWED, Renewal};
use rustix::system::sethostname;
use rustix::time::{ClockId, Timespec, clock_settime};
use vsock::{VMADDR_CID_ANY, VMADDR_CID_HOST, VsockListener, VsockStream};

use super::{GuestError, entropy};

const NANOS: u64 = 1_000_000_000;
const WARMED: [(&str, &[&str]); 4] = [
    ("node", &["--version"]),
    ("npm", &["--version"]),
    ("git", &["--version"]),
    ("python3", &["-c", "import json, ssl, urllib.request"]),
];

pub(super) fn warm_up() -> Result<(), GuestError> {
    for (program, args) in WARMED {
        let status = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(GuestError::Boot("a runtime does not start"));
        }
    }
    Ok(())
}

pub(super) fn wait_for_owner() -> Result<VsockStream, GuestError> {
    let listener = VsockListener::bind_with_cid_port(VMADDR_CID_ANY, RENEW_PORT)?;
    for mut stream in listener.incoming().flatten() {
        let from_host = stream
            .peer_addr()
            .is_ok_and(|address| address.cid() == VMADDR_CID_HOST);
        let mut bytes = [0; Renewal::SIZE];
        if from_host && stream.read_exact(&mut bytes).is_ok() {
            renew(&Renewal::decode(&bytes))?;
            return Ok(stream);
        }
    }
    Err(GuestError::Boot("nobody claimed this machine"))
}

pub(super) fn confirm(mut stream: VsockStream) -> Result<(), GuestError> {
    Ok(stream.write_all(format!("{RENEWED}\n").as_bytes())?)
}

fn renew(renewal: &Renewal) -> Result<(), GuestError> {
    entropy::renew(&renewal.seed)?;
    let now = Timespec {
        tv_sec: (renewal.unix_nanos / NANOS).cast_signed(),
        tv_nsec: (renewal.unix_nanos % NANOS).cast_signed(),
    };
    Ok(clock_settime(ClockId::Realtime, now)?)
}

pub(super) fn identify() -> Result<String, GuestError> {
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let mut id = String::new();
    for byte in random {
        let _ = write!(id, "{byte:02x}");
    }
    fs::write(MACHINE_ID_FILE, format!("{id}\n"))?;
    Ok(id)
}

pub(super) fn name_machine(id: &str) -> Result<(), GuestError> {
    Ok(sethostname(format!("sandbox-{}", &id[..12]).as_bytes())?)
}
