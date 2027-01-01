use std::fs;
use std::io;
use std::time::Duration;

use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitOptions, getpid, kill_process, set_child_subreaper, wait};
use tokio::time::{Instant, sleep};

const DEADLINE: Duration = Duration::from_secs(1);
const INTERVAL: Duration = Duration::from_millis(5);

pub(super) fn adopt() -> io::Result<()> {
    Ok(set_child_subreaper(Some(getpid()))?)
}

pub(super) async fn kill_all() -> io::Result<()> {
    let deadline = Instant::now() + DEADLINE;
    while !reaped()? {
        if Instant::now() >= deadline {
            return Err(io::Error::other("processes outlived their command"));
        }
        for child in children()? {
            let _ = kill_process(child, Signal::KILL);
        }
        sleep(INTERVAL).await;
    }
    Ok(())
}

fn reaped() -> io::Result<bool> {
    loop {
        match wait(WaitOptions::NOHANG) {
            Ok(Some(_)) | Err(Errno::INTR) => {}
            Ok(None) => return Ok(false),
            Err(Errno::CHILD) => return Ok(true),
            Err(error) => return Err(error.into()),
        }
    }
}

fn children() -> io::Result<Vec<Pid>> {
    let parent = getpid();
    let running = fs::read_dir("/proc")?
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter_map(Pid::from_raw);
    Ok(running
        .filter(|pid| parent_of(*pid) == Some(parent))
        .collect())
}

fn parent_of(pid: Pid) -> Option<Pid> {
    let stat = fs::read_to_string(format!("/proc/{}/stat", pid.as_raw_nonzero())).ok()?;
    let (_, after_name) = stat.rsplit_once(')')?;
    Pid::from_raw(after_name.split_whitespace().nth(1)?.parse().ok()?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::process::Command;

    use super::*;

    #[tokio::test]
    async fn detached_descendants_die_with_their_command() {
        adopt().unwrap();
        let script = "for i in 1 2 3; do setsid sh -c 'sleep 300 & sleep 300' & done";
        let status = Command::new("sh").args(["-c", script]).status().unwrap();
        assert!(status.success());
        sleep(Duration::from_millis(100)).await;
        assert!(!children().unwrap().is_empty());
        kill_all().await.unwrap();
        assert!(children().unwrap().is_empty());
    }
}
