mod confine;
mod container;
mod control;
mod egress;
mod exec;
mod export;
mod import;
mod init;

use std::process::{Command, ExitCode};

use forkbox_protocol::frame::FrameError;
use thiserror::Error;

pub(crate) const WORKSPACE: &str = "/workspace";
pub(crate) const REPOSITORY: &str = "/workspace/repo";
pub(crate) const HOME: &str = "/workspace/home";
pub(crate) const OUTPUT: &str = "/workspace/out";

#[derive(Debug, Error)]
pub(crate) enum GuestError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Kernel(#[from] rustix::io::Errno),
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
        _ => confine::confine().and_then(|()| run(&args)),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("forkbox-guest: {error}");
            ExitCode::FAILURE
        }
    }
}

fn agent() -> std::io::Result<Command> {
    std::env::current_exe().map(Command::new)
}

fn run(args: &[&str]) -> Result<(), GuestError> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(dispatch(args));
    runtime.shutdown_background();
    result
}

async fn dispatch(args: &[&str]) -> Result<(), GuestError> {
    match args {
        ["control"] => control::serve().await,
        ["egress"] => egress::serve().await,
        ["import"] => import::unpack_stdin(),
        ["export"] => export::serve().await,
        _ => Err(GuestError::Usage),
    }
}
