use std::io::{self, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::Stdio;
use std::thread;
use std::time::Duration;

use rustix::process::{DumpableBehavior, set_dumpable_behavior};

use super::GuestError;

const MAX_GREETING: usize = 32;
const GREETING_DEADLINE: Duration = Duration::from_secs(5);

pub(super) fn serve(services: &'static [(u32, &'static str)]) -> Result<(), GuestError> {
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    let listener = UnixListener::from(io::stdin().as_fd().try_clone_to_owned()?);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = welcome(stream, services);
        }
    });
    Ok(())
}

fn welcome(mut stream: UnixStream, services: &[(u32, &str)]) -> io::Result<()> {
    stream.set_read_timeout(Some(GREETING_DEADLINE))?;
    let mut greeting = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte)?;
        if byte == *b"\n" {
            break;
        }
        greeting.push(byte[0]);
        if greeting.len() > MAX_GREETING {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    stream.set_read_timeout(None)?;
    let port = std::str::from_utf8(&greeting)
        .ok()
        .and_then(|line| line.strip_prefix("CONNECT "))
        .and_then(|port| port.parse().ok());
    let Some((port, agent)) = services.iter().find(|(known, _)| Some(*known) == port) else {
        return Err(io::ErrorKind::NotFound.into());
    };
    stream.write_all(format!("OK {port}\n").as_bytes())?;
    let input = OwnedFd::from(stream);
    let output = input.try_clone()?;
    super::agent()?
        .arg(agent)
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::from(input))
        .stdout(Stdio::from(output))
        .stderr(Stdio::inherit())
        .spawn()
        .map(|_| ())
}
