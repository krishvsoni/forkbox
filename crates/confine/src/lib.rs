#![cfg(target_os = "linux")]

pub mod capabilities;
pub mod filter;
pub mod witness;
pub mod workload;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfineError {
    #[error("cannot build the syscall filter: {0}")]
    Filter(#[from] seccompiler::BackendError),
    #[error("cannot install the syscall filter: {0}")]
    Install(#[from] seccompiler::Error),
    #[error("cannot drop a capability: {0}")]
    Capability(#[from] rustix::io::Errno),
    #[error("cannot watch the syscall filter: {0}")]
    Watch(#[from] std::io::Error),
}

#[cfg(target_os = "linux")]
impl ConfineError {
    pub fn is_already_watched(&self) -> bool {
        matches!(self, Self::Watch(error) if error.raw_os_error() == Some(libc::EBUSY))
    }
}
