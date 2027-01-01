use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    Process,
    Container,
    UserSpaceKernel,
    MicroVm,
}

impl IsolationTier {
    pub const ALL: [Self; 4] = [
        Self::Process,
        Self::Container,
        Self::UserSpaceKernel,
        Self::MicroVm,
    ];
}

impl fmt::Display for IsolationTier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Process => "process",
            Self::Container => "container",
            Self::UserSpaceKernel => "user_space_kernel",
            Self::MicroVm => "micro_vm",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    Own,
    Trusted,
    Untrusted,
    #[default]
    Hostile,
}
