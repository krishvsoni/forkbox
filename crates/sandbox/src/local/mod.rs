mod guard;
mod sandbox;

use std::time::Duration;

use async_trait::async_trait;
use forkbox_core::identity::SandboxId;
use forkbox_core::isolation::IsolationTier;
use forkbox_protocol::sandbox::{
    CONTAINER_WALL, MICRO_VM_WALL, PROCESS_WALL, USER_SPACE_KERNEL_WALL,
};
use serde::Deserialize;

use crate::driver::{IsolationDriver, ResourceLimits, Sandbox, SandboxError};
use crate::process::{Launcher, owned};
use sandbox::LocalSandbox;

const PROBE_DEADLINE: Duration = Duration::from_secs(20);
const SWEEP_DEADLINE: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSettings {
    pub root: String,
    pub linux_launcher: Vec<String>,
    pub windows_launcher: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wall {
    Process,
    Container,
    UserSpaceKernel,
    MicroVm,
}

pub struct LocalDriver {
    helper: Launcher,
    root: String,
    wall: Wall,
}

impl Wall {
    pub const ALL: [Self; 4] = [
        Self::Process,
        Self::Container,
        Self::UserSpaceKernel,
        Self::MicroVm,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Process => PROCESS_WALL,
            Self::Container => CONTAINER_WALL,
            Self::UserSpaceKernel => USER_SPACE_KERNEL_WALL,
            Self::MicroVm => MICRO_VM_WALL,
        }
    }
}

impl LocalDriver {
    pub fn new(settings: &LocalSettings, wall: Wall) -> Self {
        let mut command = if cfg!(windows) {
            settings.windows_launcher.clone()
        } else {
            settings.linux_launcher.clone()
        };
        command.push(format!("{}/bin/forkbox-vmm", settings.root));
        let program = command.remove(0);
        Self {
            helper: Launcher::new(&program, command),
            root: settings.root.clone(),
            wall,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Health {
    pub running: u64,
    pub abandoned: u64,
    pub removed: u64,
    pub stuck: u64,
}

impl LocalDriver {
    pub async fn health(&self) -> Result<Health, SandboxError> {
        const OPERATION: &str = "sandbox health";
        let args = owned(&["--root", &self.root, "health"]);
        let answer = self.helper.run(OPERATION, &args, PROBE_DEADLINE).await?;
        let counts: Result<Vec<u64>, _> = answer.split_whitespace().map(str::parse).collect();
        match counts.as_deref() {
            Ok([running, abandoned, removed, stuck]) => Ok(Health {
                running: *running,
                abandoned: *abandoned,
                removed: *removed,
                stuck: *stuck,
            }),
            _ => Err(SandboxError::Backend {
                operation: OPERATION,
                detail: "the helper sent an unknown answer".into(),
            }),
        }
    }
}

#[async_trait]
impl IsolationDriver for LocalDriver {
    fn tier(&self) -> IsolationTier {
        match self.wall {
            Wall::Process => IsolationTier::Process,
            Wall::Container => IsolationTier::Container,
            Wall::UserSpaceKernel => IsolationTier::UserSpaceKernel,
            Wall::MicroVm => IsolationTier::MicroVm,
        }
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        let args = owned(&["--root", &self.root, "check", self.wall.name()]);
        self.helper
            .run("isolation check", &args, PROBE_DEADLINE)
            .await
            .map(|_| ())
    }

    async fn launch(
        &self,
        id: &SandboxId,
        limits: &ResourceLimits,
    ) -> Result<Box<dyn Sandbox>, SandboxError> {
        let mut sandbox = LocalSandbox::new(
            self.helper.clone(),
            &self.root,
            id,
            self.wall,
            limits.clone(),
        );
        if let Err(error) = sandbox.start().await {
            return Err(match sandbox.destroy(&|_| ()).await {
                Ok(()) => error,
                Err(cleanup) => SandboxError::Backend {
                    operation: "sandbox launch",
                    detail: format!("{error}; cleanup also failed: {cleanup}"),
                },
            });
        }
        Ok(Box::new(sandbox))
    }

    async fn sweep(&self) -> Result<Vec<String>, SandboxError> {
        let args = owned(&["--root", &self.root, "sweep"]);
        let swept = self
            .helper
            .run("sandbox sweep", &args, SWEEP_DEADLINE)
            .await?;
        Ok(swept.lines().map(ToOwned::to_owned).collect())
    }
}
