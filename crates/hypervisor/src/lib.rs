#![cfg(target_os = "linux")]

mod boot;
mod bus;
mod descriptors;
mod error;
mod machine;
mod memory;
mod serial;
mod vcpu;
mod virtio;

pub use descriptors::close_inherited;
pub use error::Error;
pub use machine::{Disk, Machine, MachineConfig};
pub use virtio::vsock::serve_channel;
