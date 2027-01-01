use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::thread;

use forkbox_confine::witness::refuse_all;
use forkbox_protocol::control::{LimitSignals, event_count};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags, recvmsg, sendmsg,
};

use super::layout::Layout;
use super::{Role, Wall};

pub(crate) fn hand_over(channel: impl AsFd, listener: &OwnedFd) -> io::Result<()> {
    let descriptors = [listener.as_fd()];
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut message = SendAncillaryBuffer::new(&mut space);
    if !message.push(SendAncillaryMessage::ScmRights(&descriptors)) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let payload = [IoSlice::new(b"1")];
    sendmsg(channel, &payload, &mut message, SendFlags::empty())?;
    Ok(())
}

pub(crate) fn receive(channel: &UnixStream) -> io::Result<Option<OwnedFd>> {
    let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
    let mut message = RecvAncillaryBuffer::new(&mut space);
    let mut payload = [0u8; 1];
    let mut buffers = [IoSliceMut::new(&mut payload)];
    recvmsg(channel, &mut buffers, &mut message, RecvFlags::CMSG_CLOEXEC)?;
    let received = message.drain().find_map(|part| match part {
        RecvAncillaryMessage::ScmRights(mut descriptors) => descriptors.next(),
        _ => None,
    });
    Ok(received)
}

pub(crate) fn count_refusals(listener: OwnedFd, record: &Path) -> io::Result<()> {
    let record = File::create_new(record)?;
    thread::spawn(move || {
        let mut total = 0u64;
        refuse_all(&listener, || {
            total += 1;
            let _ = record.write_all_at(format!("{total:020}").as_bytes(), 0);
        })
    });
    Ok(())
}

pub(crate) fn host_signals(layout: &Layout, wall: Wall, role: Role) -> LimitSignals {
    let refused = std::fs::read_to_string(layout.refusals(role));
    let shares_host_kernel = matches!(wall, Wall::Process | Wall::Container);
    let calls_uncounted = shares_host_kernel && refused.is_err();
    let cgroup = layout.cgroup(role);
    LimitSignals {
        blocked_calls: refused.map_or(0, |count| count.parse().unwrap_or_default()),
        process_limit: event_count(&cgroup.events("pids.events"), "max"),
        memory_kills: event_count(&cgroup.events("memory.events"), "oom_kill"),
        open_file_limit: 0,
        calls_uncounted,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, deprecated)]
mod tests {
    use std::process::{Command, Stdio};
    use std::time::Duration;

    use forkbox_confine::workload::install_watched;
    use rustix::io::Errno;
    use rustix::thread::{UnshareFlags, unshare};

    use super::*;

    const PROBE: &str = "FORKBOX_WITNESS_PROBE";

    #[test]
    fn calls_refused_in_another_process_are_counted_here() {
        if std::env::var_os(PROBE).is_some() {
            if let Some(listener) = install_watched().unwrap() {
                hand_over(io::stderr(), &listener).unwrap();
            }
            for _ in 0..3 {
                assert_eq!(unshare(UnshareFlags::FILES), Err(Errno::PERM));
            }
            return;
        }
        let record = std::env::temp_dir().join(format!("forkbox-calls-{}", std::process::id()));
        let (near, far) = UnixStream::pair().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "linux::witness::tests::calls_refused_in_another_process_are_counted_here",
            ])
            .env(PROBE, "1")
            .stderr(Stdio::from(OwnedFd::from(far)))
            .spawn()
            .unwrap();
        let listener = receive(&near).unwrap();
        let watched = listener.is_some();
        if let Some(listener) = listener {
            count_refusals(listener, &record).unwrap();
        } else {
            println!("this system already watches its system calls");
        }
        assert!(child.wait().unwrap().success());
        if watched {
            thread::sleep(Duration::from_millis(50));
            let count: u64 = std::fs::read_to_string(&record).unwrap().parse().unwrap();
            assert_eq!(count, 3);
            std::fs::remove_file(record).unwrap();
        }
    }
}
