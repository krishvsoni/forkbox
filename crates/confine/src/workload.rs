use seccompiler::SeccompAction;

use crate::ConfineError;
use crate::filter::{self, always, argument_is, pretend_missing, without_namespaces};

const FAMILIES: [i32; 3] = [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6];
const TERMINAL_AND_FILE_REQUESTS: [i32; 7] = [
    libc::FIONBIO,
    libc::FIONREAD,
    libc::FIOCLEX,
    libc::FIONCLEX,
    libc::TCGETS,
    libc::TIOCGWINSZ,
    libc::TIOCGPGRP,
];

macro_rules! syscalls {
    ($($name:ident)*) => { [$(libc::$name),*] };
}

const FILES: &[i64] = &syscalls![
    SYS_access SYS_chdir SYS_chmod SYS_chown SYS_close SYS_close_range SYS_copy_file_range SYS_creat
    SYS_dup SYS_dup2 SYS_dup3 SYS_faccessat SYS_faccessat2 SYS_fadvise64 SYS_fallocate SYS_fchdir
    SYS_fchmod SYS_fchmodat SYS_fchown SYS_fchownat SYS_fcntl SYS_fdatasync SYS_fgetxattr
    SYS_flistxattr SYS_flock SYS_fstat SYS_fstatfs SYS_fsync SYS_ftruncate SYS_futimesat SYS_getcwd
    SYS_getdents SYS_getdents64 SYS_getxattr SYS_inotify_add_watch SYS_inotify_init
    SYS_inotify_init1 SYS_inotify_rm_watch SYS_lchown SYS_lgetxattr SYS_link SYS_linkat
    SYS_listxattr SYS_llistxattr SYS_lseek SYS_lstat SYS_mkdir SYS_mkdirat SYS_newfstatat SYS_open
    SYS_openat SYS_openat2 SYS_pread64 SYS_preadv SYS_preadv2 SYS_pwrite64 SYS_pwritev
    SYS_pwritev2 SYS_read SYS_readlink SYS_readlinkat SYS_readv SYS_rename SYS_renameat
    SYS_renameat2 SYS_rmdir SYS_sendfile SYS_splice SYS_stat SYS_statfs SYS_statx SYS_symlink
    SYS_symlinkat SYS_sync SYS_sync_file_range SYS_syncfs SYS_tee SYS_truncate SYS_umask SYS_unlink
    SYS_unlinkat SYS_utime SYS_utimensat SYS_utimes SYS_write SYS_writev
];

const PROCESSES: &[i64] = &syscalls![
    SYS_alarm SYS_arch_prctl SYS_brk SYS_capget SYS_clock_getres SYS_clock_gettime
    SYS_clock_nanosleep SYS_execve SYS_execveat SYS_exit SYS_exit_group SYS_fork SYS_futex
    SYS_get_robust_list SYS_getcpu SYS_getegid SYS_geteuid SYS_getgid SYS_getgroups SYS_getitimer
    SYS_getpgid SYS_getpgrp SYS_getpid SYS_getppid SYS_getpriority SYS_getrandom SYS_getresgid
    SYS_getresuid SYS_getrlimit SYS_getrusage SYS_getsid SYS_gettid SYS_gettimeofday SYS_getuid
    SYS_kill SYS_madvise SYS_membarrier SYS_memfd_create SYS_mincore SYS_mlock SYS_mmap SYS_mprotect
    SYS_mremap SYS_msync SYS_munlock SYS_munmap SYS_nanosleep SYS_pause SYS_pidfd_open
    SYS_pidfd_send_signal SYS_pkey_alloc SYS_pkey_free SYS_pkey_mprotect SYS_prctl SYS_prlimit64
    SYS_restart_syscall SYS_rseq SYS_rt_sigaction SYS_rt_sigpending SYS_rt_sigprocmask
    SYS_rt_sigqueueinfo SYS_rt_sigreturn SYS_rt_sigsuspend SYS_rt_sigtimedwait SYS_sched_get_priority_max
    SYS_sched_get_priority_min SYS_sched_getaffinity SYS_sched_getparam SYS_sched_getscheduler
    SYS_sched_yield SYS_seccomp SYS_set_robust_list SYS_set_tid_address SYS_setitimer SYS_setpgid
    SYS_setpriority SYS_setrlimit SYS_setsid SYS_sigaltstack SYS_sysinfo SYS_tgkill SYS_time
    SYS_timer_create SYS_timer_delete SYS_timer_getoverrun SYS_timer_gettime SYS_timer_settime
    SYS_times SYS_tkill SYS_uname SYS_vfork SYS_wait4 SYS_waitid
];

const CHANNELS: &[i64] = &syscalls![
    SYS_accept SYS_accept4 SYS_bind SYS_connect SYS_epoll_create SYS_epoll_create1 SYS_epoll_ctl
    SYS_epoll_pwait SYS_epoll_pwait2 SYS_epoll_wait SYS_eventfd SYS_eventfd2 SYS_getpeername
    SYS_getsockname SYS_getsockopt SYS_listen SYS_pipe SYS_pipe2 SYS_poll SYS_ppoll SYS_pselect6
    SYS_recvfrom SYS_recvmmsg SYS_recvmsg SYS_select SYS_sendmmsg SYS_sendmsg SYS_sendto
    SYS_setsockopt SYS_shutdown SYS_signalfd SYS_signalfd4 SYS_timerfd_create SYS_timerfd_gettime
    SYS_timerfd_settime
];

pub fn install() -> Result<(), ConfineError> {
    pretend_missing(libc::SYS_clone3)?;
    let mut rules = always([FILES, PROCESSES, CHANNELS, &[libc::SYS_clone3]].concat());
    rules.insert(libc::SYS_clone, without_namespaces()?);
    for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
        rules.insert(syscall, argument_is(0, FAMILIES)?);
    }
    rules.insert(libc::SYS_ioctl, argument_is(1, TERMINAL_AND_FILE_REQUESTS)?);
    let refused = SeccompAction::Errno(libc::EPERM.unsigned_abs());
    filter::install(rules, refused)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, deprecated)]
mod tests {
    use std::process::Command;

    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketType, socket};
    use rustix::thread::{UnshareFlags, set_no_new_privs, unshare};

    use super::*;

    const PROBE: &str = "FORKBOX_FILTER_PROBE";

    #[test]
    fn workload_reaches_only_listed_calls() {
        if std::env::var_os(PROBE).is_some() {
            set_no_new_privs(true).unwrap();
            install().unwrap();
            assert!(socket(AddressFamily::INET, SocketType::STREAM, None).is_ok());
            for family in [
                AddressFamily::VSOCK,
                AddressFamily::NETLINK,
                AddressFamily::PACKET,
            ] {
                let refused = socket(family, SocketType::RAW, None).unwrap_err();
                assert_eq!(refused, Errno::PERM);
            }
            let unlisted = unshare(UnshareFlags::FILES).unwrap_err();
            assert_eq!(unlisted, Errno::PERM);
            return;
        }
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "workload::tests::workload_reaches_only_listed_calls",
            ])
            .env(PROBE, "1")
            .status()
            .unwrap();
        assert!(status.success(), "{status}");
    }
}
