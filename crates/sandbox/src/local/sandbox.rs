use std::time::Duration;

use async_trait::async_trait;
use forkbox_core::identity::SandboxId;
use forkbox_protocol::control::LimitSignals;
use forkbox_protocol::sandbox::{
    CONTROL_PORT, EGRESS_PORT, EXPORT_MODE, EXPORT_PORT, HELPER_READY, HOST_SIGNALS, IMPORT_PORT,
    SANDBOX_MODE, TeardownStep, UNCOUNTED,
};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::time::timeout;

use super::Wall;
use super::guard::{Guard, complaint, follow};
use crate::driver::{Channel, ChannelKind, Exported, ResourceLimits, Sandbox, SandboxError};
use crate::process::{Launcher, owned};
use crate::transfer::{confirm_import, request_export, wait_for_exporter, with_length};

const BOOT_DEADLINE: Duration = Duration::from_secs(90);
const HALT_DEADLINE: Duration = Duration::from_secs(15);
const DESTROY_DEADLINE: Duration = Duration::from_secs(60);
const MAX_READY: u64 = 512;
const MAX_FAREWELL: u64 = 4096;
const IMPORT_DEADLINE: Duration = Duration::from_secs(120);

pub(super) struct LocalSandbox {
    helper: Launcher,
    id: String,
    root: String,
    wall: Wall,
    limits: ResourceLimits,
    guard: Option<Guard>,
    machine: Option<Channel>,
    origin: String,
    stopped: bool,
    orphans: usize,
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
            guard: None,
            machine: None,
            origin: String::new(),
            stopped: false,
            orphans: 0,
        }
    }

    pub(super) async fn start(&mut self) -> Result<(), SandboxError> {
        let mut args = self.args(&["hold"]);
        args.extend(self.shape());
        let guard = self.helper.attach("sandbox quota", &args)?;
        let guard = Guard::take(guard).await?;
        self.orphans = guard.orphans();
        self.guard = Some(guard);
        let (machine, origin) = self.boot(SANDBOX_MODE).await?;
        self.machine = Some(machine);
        self.origin = origin;
        Ok(())
    }

    fn shape(&self) -> Vec<String> {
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
        shape
            .iter()
            .flat_map(|(flag, value)| [(*flag).to_owned(), value.to_string()])
            .collect()
    }

    async fn boot(&self, role: &str) -> Result<(Channel, String), SandboxError> {
        let mut args = self.args(&["run", self.wall.name(), role]);
        args.extend(self.shape());
        let mut machine = self.helper.attach("sandbox boot", &args)?;
        let mut line = String::new();
        let mut reader = BufReader::new((&mut machine.reader).take(MAX_READY));
        match timeout(BOOT_DEADLINE, reader.read_line(&mut line)).await {
            Ok(Ok(_)) if line.starts_with(HELPER_READY) => {
                let origin = line[HELPER_READY.len()..].trim().to_owned();
                Ok((machine, origin))
            }
            Ok(_) => {
                drop(machine.writer);
                Err(SandboxError::Backend {
                    operation: "sandbox boot",
                    detail: complaint(machine.carrier).await,
                })
            }
            Err(_) => Err(SandboxError::Timeout("sandbox boot")),
        }
    }

    async fn halt(&mut self) -> Result<LimitSignals, SandboxError> {
        let Some(mut machine) = self.machine.take() else {
            return Ok(LimitSignals::default());
        };
        drop(machine.writer);
        let Some(mut helper) = machine.carrier else {
            return Ok(LimitSignals::default());
        };
        let mut farewell = String::new();
        let ending = async {
            let mut output = (&mut machine.reader).take(MAX_FAREWELL);
            let _ = output.read_to_string(&mut farewell).await;
            helper.wait().await
        };
        match timeout(HALT_DEADLINE, ending).await {
            Ok(Ok(status)) if status.success() => Ok(host_signals(&farewell)),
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

#[async_trait]
impl Sandbox for LocalSandbox {
    fn origin(&self) -> &str {
        &self.origin
    }

    fn orphans_removed(&self) -> usize {
        self.orphans
    }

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

    async fn stop(&mut self) -> Result<LimitSignals, SandboxError> {
        let signals = self.halt().await?;
        self.stopped = true;
        Ok(signals)
    }

    async fn export(&mut self, path: &str, max_bytes: u64) -> Result<Exported, SandboxError> {
        if !self.stopped {
            return Err(SandboxError::StillRunning);
        }
        self.machine = Some(self.boot(EXPORT_MODE).await?.0);
        let args = self.connect(EXPORT_MODE, EXPORT_PORT);
        let mut channel = self.helper.attach("export channel", &args)?;
        wait_for_exporter(&mut channel).await?;
        request_export(&mut channel, path, max_bytes).await
    }

    async fn destroy(
        &mut self,
        report: &(dyn Fn(TeardownStep) + Send + Sync),
    ) -> Result<(), SandboxError> {
        let halted = self.halt().await;
        let guarded = match self.guard.take() {
            Some(guard) => guard.destroy(report).await.is_ok(),
            None => false,
        };
        if !guarded {
            let steps = self
                .helper
                .run(
                    "sandbox cleanup",
                    &self.args(&["destroy"]),
                    DESTROY_DEADLINE,
                )
                .await?;
            if !follow(&mut steps.as_bytes(), report).await {
                return Err(SandboxError::Backend {
                    operation: "sandbox cleanup",
                    detail: "the steps are incomplete".into(),
                });
            }
        }
        halted.map(|_| ())
    }
}

fn host_signals(farewell: &str) -> LimitSignals {
    let line = farewell
        .lines()
        .find_map(|line| line.strip_prefix(HOST_SIGNALS));
    let counts: Vec<&str> = line.unwrap_or_default().split_whitespace().collect();
    let [blocked_calls, process_limit, memory_kills] = counts[..] else {
        return LimitSignals {
            calls_uncounted: true,
            ..LimitSignals::default()
        };
    };
    let count = |text: &str| text.parse().unwrap_or_default();
    LimitSignals {
        blocked_calls: count(blocked_calls),
        process_limit: count(process_limit),
        memory_kills: count(memory_kills),
        open_file_limit: 0,
        calls_uncounted: blocked_calls == UNCOUNTED,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_count_is_never_read_as_zero() {
        let counted = host_signals("signals 7 2 1\n");
        assert_eq!((counted.blocked_calls, counted.memory_kills), (7, 1));
        assert!(!counted.calls_uncounted);
        let uncounted = host_signals("noise\nsignals - 2 1\n");
        assert_eq!(uncounted.process_limit, 2);
        assert!(uncounted.calls_uncounted);
        assert!(host_signals("").calls_uncounted);
    }
}
