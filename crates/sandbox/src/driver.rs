use std::time::Duration;

use async_trait::async_trait;
use forkbox_core::identity::SandboxId;
use forkbox_core::isolation::IsolationTier;
use forkbox_core::trust::Untrusted;
use forkbox_protocol::control::LimitSignals;
use forkbox_protocol::export::RefusalCause;
use forkbox_protocol::sandbox::TeardownStep;
use serde::Deserialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::process::Child;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("{operation} failed: {detail}")]
    Backend {
        operation: &'static str,
        detail: String,
    },
    #[error("{0} timed out")]
    Timeout(&'static str),
    #[error("guest must be stopped before anything is exported")]
    StillRunning,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    pub cpus: u32,
    pub memory_mib: u32,
    pub pids: u32,
    pub open_files: u32,
    pub workspace_mib: u32,
    pub workspace_inodes: u32,
    pub tmp_mib: u32,
    pub lifetime_secs: u64,
}

impl ResourceLimits {
    pub fn lifetime(&self) -> Duration {
        Duration::from_secs(self.lifetime_secs)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelKind {
    Control,
    Egress,
}

pub type ChannelReader = Box<dyn AsyncRead + Send + Sync + Unpin>;
pub type ChannelWriter = Box<dyn AsyncWrite + Send + Sync + Unpin>;

pub struct Channel {
    pub reader: ChannelReader,
    pub writer: ChannelWriter,
    pub carrier: Option<Child>,
}

#[derive(Debug)]
pub enum Exported {
    File(Untrusted<Vec<u8>>),
    Missing,
    Refused { cause: RefusalCause, reason: String },
}

#[async_trait]
pub trait IsolationDriver: Send + Sync {
    fn tier(&self) -> IsolationTier;

    async fn probe(&self) -> Result<(), SandboxError>;

    async fn launch(
        &self,
        id: &SandboxId,
        limits: &ResourceLimits,
    ) -> Result<Box<dyn Sandbox>, SandboxError>;

    async fn sweep(&self) -> Result<Vec<String>, SandboxError>;
}

#[async_trait]
pub trait Sandbox: Send + Sync {
    fn origin(&self) -> &str;

    fn orphans_removed(&self) -> usize {
        0
    }

    async fn import(&self, archive: Vec<u8>) -> Result<(), SandboxError>;

    async fn open(&self, kind: ChannelKind) -> Result<Channel, SandboxError>;

    async fn stop(&mut self) -> Result<LimitSignals, SandboxError>;

    async fn export(&mut self, path: &str, max_bytes: u64) -> Result<Exported, SandboxError>;

    async fn destroy(
        &mut self,
        report: &(dyn Fn(TeardownStep) + Send + Sync),
    ) -> Result<(), SandboxError>;
}
