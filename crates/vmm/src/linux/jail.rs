use std::path::Path;

use anyhow::{Context, bail};
use forkbox_confine::filter::{self, always, argument_is};
use rustix::process::{
    DumpableBehavior, Gid, Resource, Rlimit, Signal, Uid, chdir, chroot, getppid,
    set_dumpable_behavior, set_parent_process_death_signal, setrlimit,
};
use rustix::thread::{
    UnshareFlags, set_no_new_privs, set_thread_groups, set_thread_res_gid, set_thread_res_uid,
};
use seccompiler::SeccompAction;

use super::privileges::NEVER_DUMP;

const MAX_OPEN_FILES: u64 = 128;
const RUN_VIRTUAL_CPU: i32 = 0xae80;

const ALLOWED: [i64; 37] = [
    libc::SYS_accept4,
    libc::SYS_brk,
    libc::SYS_clock_gettime,
    libc::SYS_close,
    libc::SYS_exit,
    libc::SYS_exit_group,
    libc::SYS_fdatasync,
    libc::SYS_futex,
    libc::SYS_getpid,
    libc::SYS_getrandom,
    libc::SYS_gettid,
    libc::SYS_madvise,
    libc::SYS_mmap,
    libc::SYS_mremap,
    libc::SYS_munmap,
    libc::SYS_nanosleep,
    libc::SYS_poll,
    libc::SYS_ppoll,
    libc::SYS_pread64,
    libc::SYS_preadv2,
    libc::SYS_pwrite64,
    libc::SYS_pwritev2,
    libc::SYS_read,
    libc::SYS_readv,
    libc::SYS_recvfrom,
    libc::SYS_recvmsg,
    libc::SYS_restart_syscall,
    libc::SYS_rt_sigaction,
    libc::SYS_rt_sigprocmask,
    libc::SYS_rt_sigreturn,
    libc::SYS_sched_yield,
    libc::SYS_sendto,
    libc::SYS_shutdown,
    libc::SYS_sigaltstack,
    libc::SYS_tkill,
    libc::SYS_write,
    libc::SYS_writev,
];

#[allow(deprecated)]
pub(crate) fn enter(root: &Path, user: u32, disk_size: u64) -> anyhow::Result<()> {
    rustix::thread::unshare(
        UnshareFlags::NEWNS | UnshareFlags::NEWNET | UnshareFlags::NEWIPC | UnshareFlags::NEWUTS,
    )
    .context("cannot leave the host namespaces")?;
    chroot(root).context("cannot enter the jail")?;
    chdir("/")?;
    limit(Resource::Nofile, MAX_OPEN_FILES)?;
    limit(Resource::Core, NEVER_DUMP)?;
    limit(Resource::Fsize, disk_size)?;

    let (uid, gid) = (Uid::from_raw(user), Gid::from_raw(user));
    set_thread_groups(&[])?;
    set_thread_res_gid(gid, gid, gid)?;
    set_thread_res_uid(uid, uid, uid)?;
    set_no_new_privs(true)?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    set_parent_process_death_signal(Some(Signal::KILL))?;
    if getppid().is_none_or(|parent| parent.as_raw_nonzero().get() == 1) {
        bail!("supervisor is gone");
    }
    Ok(())
}

pub(crate) fn seal() -> anyhow::Result<()> {
    let mut rules = always(ALLOWED);
    rules.insert(libc::SYS_ioctl, argument_is(1, [RUN_VIRTUAL_CPU])?);
    rules.insert(libc::SYS_fcntl, argument_is(1, [libc::F_GETFL])?);
    Ok(filter::install(rules, SeccompAction::KillProcess)?)
}

fn limit(resource: Resource, value: u64) -> anyhow::Result<()> {
    let limit = Rlimit {
        current: Some(value),
        maximum: Some(value),
    };
    Ok(setrlimit(resource, limit)?)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs::File;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    use super::*;

    const PROBE: &str = "FORKBOX_JAIL_PROBE";

    #[test]
    fn sealed_process_dies_when_it_opens_a_file() {
        if std::env::var_os(PROBE).is_some() {
            set_no_new_privs(true).unwrap();
            seal().unwrap();
            let _ = File::open("/etc/hostname");
            std::process::exit(0);
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "linux::jail::tests::sealed_process_dies_when_it_opens_a_file",
            ])
            .env(PROBE, "1")
            .status()
            .unwrap();
        assert_eq!(status.signal(), Some(libc::SIGSYS), "{status}");
    }
}
