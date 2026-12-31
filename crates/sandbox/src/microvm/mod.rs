mod sandbox;

use async_trait::async_trait;
use forkbox_core::identity::SandboxId;
use forkbox_core::isolation::IsolationTier;
use serde::Deserialize;

use crate::driver::{IsolationDriver, ResourceLimits, Sandbox, SandboxError};
use sandbox::MicroVmSandbox;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MicroVmSettings {
    pub root: String,
    pub linux_launcher: Vec<String>,
    pub windows_launcher: Vec<String>,
}

pub struct MicroVmDriver {
    settings: MicroVmSettings,
}

impl MicroVmDriver {
    pub fn new(settings: MicroVmSettings) -> Self {
        Self { settings }
    }
}

#[async_trait]
impl IsolationDriver for MicroVmDriver {
    fn tier(&self) -> IsolationTier {
        IsolationTier::MicroVm
    }

    async fn launch(
        &self,
        id: &SandboxId,
        limits: &ResourceLimits,
    ) -> Result<Box<dyn Sandbox>, SandboxError> {
        let mut sandbox = MicroVmSandbox::new(id, &self.settings, limits.clone());
        if let Err(error) = sandbox.start().await {
            return Err(match sandbox.destroy().await {
                Ok(()) => error,
                Err(cleanup) => SandboxError::Backend {
                    operation: "microVM launch",
                    detail: format!("{error}; cleanup also failed: {cleanup}"),
                },
            });
        }
        Ok(Box::new(sandbox))
    }
}
