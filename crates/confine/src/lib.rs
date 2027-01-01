#![cfg(target_os = "linux")]

pub mod capabilities;
pub mod filter;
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
}
