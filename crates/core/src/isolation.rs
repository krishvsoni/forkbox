use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationTier {
    SharedKernel,
    UserSpaceKernel,
    MicroVm,
}

impl fmt::Display for IsolationTier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::SharedKernel => "shared_kernel",
            Self::UserSpaceKernel => "user_space_kernel",
            Self::MicroVm => "micro_vm",
        })
    }
}
