mod container;
mod control;
mod egress;
mod entropy;
mod exec;
mod export;
mod import;
mod init;
mod leftovers;
mod renewal;
mod signals;

use std::process::{Command, ExitCode};

use forkbox_confine::{ConfineError, workload};
use forkbox_protocol::frame::FrameError;
use rustix::process::{DumpableBehavior, set_dumpable_behavior};
use thiserror::Error;

use signals::Signals;

pub(crate) const WORKSPACE: &str = "/workspace";
pub(crate) const REPOSITORY: &str = "/workspace/repo";
pub(crate) const HOME: &str = "/workspace/home";
pub(crate) const OUTPUT: &str = "/workspace/out";
pub(crate) const AGENT_CGROUP: &str = "/cgroup/agent";
const FILTERED: &str = "Seccomp:\t2";

#[derive(Debug, Error)]
pub(crate) enum GuestError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Kernel(#[from] rustix::io::Errno),
    #[error(transparent)]
    Confine(#[from] ConfineError),
    #[error("{0}")]
    Boot(&'static str),
    #[error("archive ended early")]
    Truncated,
    #[error("unsafe archive entry")]
    UnsafeEntry,
    #[error("usage: forkbox-guest control | egress | import | export")]
    Usage,
}

pub(crate) fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        _ if std::process::id() == 1 => init::boot(),
        ["enter", agent] => init::enter(agent),
        _ => confine(&args).and_then(|signals| run(&args, signals)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("forkbox-guest: {error}");
            ExitCode::FAILURE
        }
    }
}

fn confine(args: &[&str]) -> Result<Signals, GuestError> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    if status.lines().any(|line| line == FILTERED) {
        return Ok(Signals::new(None));
    }
    if args == ["control"] {
        return Ok(Signals::new(Some(workload::install_counted()?)));
    }
    workload::install()?;
    Ok(Signals::new(None))
}

fn agent() -> std::io::Result<Command> {
    std::env::current_exe().map(Command::new)
}

fn run(args: &[&str], signals: Signals) -> Result<(), GuestError> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(dispatch(args, signals));
    runtime.shutdown_background();
    result
}

async fn dispatch(args: &[&str], signals: Signals) -> Result<(), GuestError> {
    match args {
        ["control"] => control::serve(signals).await,
        ["egress"] => egress::serve().await,
        ["import"] => import::unpack_stdin(),
        ["export"] => export::serve().await,
        _ => Err(GuestError::Usage),
    }
}
