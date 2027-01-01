use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("KVM refused to {0}: {1}")]
    Kvm(&'static str, kvm_ioctls::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("kernel image is invalid: {0}")]
    Kernel(&'static str),
    #[error("machine shape is invalid: {0}")]
    Shape(&'static str),
    #[error("guest used memory outside its range")]
    OutOfRange,
    #[error("guest broke the virtio protocol: {0}")]
    Protocol(&'static str),
    #[error("snapshot failed: {0}")]
    Snapshot(&'static str),
    #[error("virtual CPU stopped: {0}")]
    Cpu(String),
}

impl From<rustix::io::Errno> for Error {
    fn from(error: rustix::io::Errno) -> Self {
        Self::Io(error.into())
    }
}
