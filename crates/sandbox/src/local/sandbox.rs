use std::time::Duration;

use async_trait::async_trait;
use forkbox_core::identity::SandboxId;
use forkbox_protocol::sandbox::{
    CONTROL_PORT, EGRESS_PORT, EXPORT_MODE, EXPORT_PORT, HELPER_READY, IMPORT_PORT, SANDBOX_MODE,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::time::timeout;

use super::Wall;
use crate::driver::{Channel, ChannelKind, Exported, ResourceLimits, Sandbox, SandboxError};
use crate::process::{Launcher, owned};
use crate::transfer::{confirm_import, request_export, wait_for_exporter, with_length};

const BOOT_DEADLINE: Duration = Duration::from_secs(40);
const HALT_DEADLINE: Duration = Duration::from_secs(15);
const MAX_COMPLAINT: u64 = 500;
const IMPORT_DEADLINE: Duration = Duration::from_secs(120);

pub(super) struct LocalSandbox {
    helper: Launcher,
    id: String,
    root: String,
    wall: Wall,
    limits: ResourceLimits,
    machine: Option<Channel>,
    stopped: bool,
}

impl LocalSandbox {
    pub(super) fn new(
        helper: Launcher,
        root: &str,
        id: &SandboxId,
        wall: Wall,
        limits: ResourceLimits,
    ) -> Self {
        Self {
            helper,
            id: id.to_string(),
            root: root.to_owned(),
            wall,
            limits,
            machine: None,
            stopped: false,
        }
    }

    pub(super) async fn start(&mut self) -> Result<(), SandboxError> {
        self.machine = Some(self.boot(SANDBOX_MODE).await?);
        Ok(())
    }

    async fn boot(&self, role: &str) -> Result<Channel, SandboxError> {
        let limits = &self.limits;
        let shape = [
            ("--cpus", u64::from(limits.cpus)),
            ("--memory-mib", u64::from(limits.memory_mib)),
            ("--pids", u64::from(limits.pids)),
            ("--open-files", u64::from(limits.open_files)),
            ("--workspace-mib", u64::from(limits.workspace_mib)),
            ("--workspace-inodes", u64::from(limits.workspace_inodes)),
            ("--tmp-mib", u64::from(limits.tmp_mib)),
            ("--lifetime-secs", limits.lifetime_secs),
        ];
        let mut args = self.args(&["run", self.wall.name(), role]);
        args.extend(
            shape
                .iter()
                .flat_map(|(flag, value)| [(*flag).to_owned(), value.to_string()]),
        );
        let mut machine = self.helper.attach("sandbox boot", &args)?;
        let mut line = String::new();
        let mut reader = BufReader::new((&mut machine.reader).take(64));
        match timeout(BOOT_DEADLINE, reader.read_line(&mut line)).await {
            Ok(Ok(_)) if line.trim() == HELPER_READY => Ok(machine),
            Ok(_) => Err(SandboxError::Backend {
                operation: "sandbox boot",
                detail: complaint(machine).await,
            }),
            Err(_) => Err(SandboxError::Timeout("sandbox boot")),
        }
    }

    async fn halt(&mut self) -> Result<(), SandboxError> {
        let Some(machine) = self.machine.take() else {
            return Ok(());
        };
        drop(machine.writer);
        let Some(mut helper) = machine.carrier else {
            return Ok(());
        };
        match timeout(HALT_DEADLINE, helper.wait()).await {
            Ok(Ok(status)) if status.success() => Ok(()),
            Ok(Ok(status)) => Err(SandboxError::Backend {
                operation: "sandbox stop",
                detail: format!("helper ended with {status}"),
            }),
            Ok(Err(error)) => Err(SandboxError::Backend {
                operation: "sandbox stop",
                detail: error.to_string(),
            }),
            Err(_) => Err(SandboxError::Timeout("sandbox stop")),
        }
    }

    fn connect(&self, role: &str, port: u32) -> Vec<String> {
        self.args(&["connect", role, &port.to_string()])
    }

    fn args(&self, command: &[&str]) -> Vec<String> {
        let mut args = owned(&["--root", &self.root, "--id", &self.id]);
        args.extend(owned(command));
        args
    }
}

async fn complaint(machine: Channel) -> String {
    drop(machine.writer);
    let mut text = String::new();
    if let Some(stderr) = machine.carrier.and_then(|mut helper| helper.stderr.take()) {
        let mut stderr = stderr.take(MAX_COMPLAINT);
        let _ = timeout(HALT_DEADLINE, stderr.read_to_string(&mut text)).await;
    }
    if text.trim().is_empty() {
        "helper exited without a reason".into()
    } else {
        text.trim().to_owned()
    }
}

#[async_trait]
impl Sandbox for LocalSandbox {
    async fn import(&self, archive: Vec<u8>) -> Result<(), SandboxError> {
        let args = self.connect(SANDBOX_MODE, IMPORT_PORT);
        let reply = self
            .helper
            .run_with_input(
                "source import",
                &args,
                &with_length(&archive),
                IMPORT_DEADLINE,
            )
            .await?;
        confirm_import(&reply)
    }

    async fn open(&self, kind: ChannelKind) -> Result<Channel, SandboxError> {
        let (operation, port) = match kind {
            ChannelKind::Control => ("control channel", CONTROL_PORT),
            ChannelKind::Egress => ("egress channel", EGRESS_PORT),
        };
        self.helper
            .attach(operation, &self.connect(SANDBOX_MODE, port))
    }

    async fn stop(&mut self) -> Result<(), SandboxError> {
        self.halt().await?;
        self.stopped = true;
        Ok(())
    }

    async fn export(&mut self, path: &str, max_bytes: u64) -> Result<Exported, SandboxError> {
        if !self.stopped {
            return Err(SandboxError::StillRunning);
        }
        self.machine = Some(self.boot(EXPORT_MODE).await?);
        let args = self.connect(EXPORT_MODE, EXPORT_PORT);
        let mut channel = self.helper.attach("export channel", &args)?;
        wait_for_exporter(&mut channel).await?;
        request_export(&mut channel, path, max_bytes).await
    }

    async fn destroy(&mut self) -> Result<(), SandboxError> {
        let halted = self.halt().await;
        let args = self.args(&["destroy"]);
        self.helper
            .run("sandbox cleanup", &args, HALT_DEADLINE)
            .await?;
        halted
    }
}
