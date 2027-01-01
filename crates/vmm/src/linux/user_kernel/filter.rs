use forkbox_confine::filter::{self, always, argument_is, pretend_missing, without_namespaces};
use seccompiler::SeccompAction;

macro_rules! syscalls {
    ($($name:ident)*) => { [$(libc::$name),*] };
}

const MEMORY: &[i64] = &syscalls![
    SYS_brk SYS_madvise SYS_memfd_create SYS_mmap SYS_mprotect SYS_mremap SYS_munmap
];

const FILES: &[i64] = &syscalls![
    SYS_access SYS_close SYS_close_range SYS_dup2 SYS_fallocate SYS_fcntl SYS_fdatasync SYS_fstat SYS_fsync SYS_ftruncate
    SYS_getdents64 SYS_ioctl SYS_lseek SYS_lstat SYS_mkdir SYS_newfstatat SYS_open SYS_openat
    SYS_pread64 SYS_pwrite64 SYS_read SYS_readlink SYS_readlinkat SYS_rmdir SYS_stat SYS_statfs
    SYS_unlink SYS_write SYS_writev
];

const EVENTS: &[i64] = &syscalls![
    SYS_connect SYS_epoll_create SYS_epoll_create1 SYS_epoll_ctl SYS_epoll_wait SYS_eventfd2
    SYS_pipe SYS_pipe2 SYS_poll SYS_recvmsg SYS_sendmsg
];

const TIME: &[i64] = &syscalls![
    SYS_clock_gettime SYS_clock_nanosleep SYS_nanosleep SYS_setitimer SYS_timer_create
    SYS_timer_delete SYS_timer_gettime SYS_timer_settime
];

const PROCESSES: &[i64] = &syscalls![
    SYS_arch_prctl SYS_execve SYS_execveat SYS_exit SYS_exit_group SYS_futex SYS_getpid SYS_getppid
    SYS_getrandom SYS_getrlimit SYS_gettid SYS_kill SYS_personality SYS_prctl SYS_prlimit64
    SYS_ptrace SYS_restart_syscall SYS_rseq SYS_rt_sigaction SYS_rt_sigprocmask SYS_rt_sigreturn
    SYS_rt_sigsuspend SYS_sched_getaffinity SYS_sched_yield SYS_set_robust_list
    SYS_set_tid_address SYS_setrlimit SYS_setsid SYS_sigaltstack SYS_tgkill SYS_tkill SYS_uname
    SYS_wait4
];

pub(super) fn install() -> anyhow::Result<()> {
    pretend_missing(libc::SYS_clone3)?;
    let mut rules = always([MEMORY, FILES, EVENTS, TIME, PROCESSES, &[libc::SYS_clone3]].concat());
    rules.insert(libc::SYS_clone, without_namespaces()?);
    for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
        rules.insert(syscall, argument_is(0, [libc::AF_UNIX])?);
    }
    Ok(filter::install(rules, SeccompAction::KillProcess)?)
}
