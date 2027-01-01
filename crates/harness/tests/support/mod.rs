use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use forkbox_core::identity::SandboxId;
use forkbox_core::isolation::IsolationTier;
use forkbox_core::trust::Untrusted;
use forkbox_egress::{
    Lease, LeaseRequest, Upstream, UpstreamError, UpstreamRequest, UpstreamResponse, Vault,
    VaultError,
};
use forkbox_protocol::control::{self, Call, CommandOutput, Hello, LimitSignals, Outcome, RunCmd};
use forkbox_protocol::egress::{Downbound, Grant, Upbound};
use forkbox_protocol::frame::{CONTROL_FRAME_LIMIT, EGRESS_FRAME_LIMIT, read_frame, write_frame};
use forkbox_sandbox::{
    Channel, ChannelKind, Exported, IsolationDriver, ResourceLimits, Sandbox, SandboxError,
    TeardownStep,
};
use tokio::io::{DuplexStream, duplex, split};

pub type Respond = fn(&RunCmd) -> Option<CommandOutput>;

#[derive(Clone)]
pub struct FakeDriver {
    pub tier: IsolationTier,
    pub respond: Respond,
    pub artifact: Vec<u8>,
    pub calls: Arc<Mutex<Vec<String>>>,
    pub leaks: bool,
    pub usable: bool,
    pub signals: LimitSignals,
}

struct FakeSandbox {
    driver: FakeDriver,
}

impl FakeDriver {
    pub fn new(artifact: &str) -> Self {
        Self {
            tier: IsolationTier::MicroVm,
            respond: |_| {
                Some(CommandOutput {
                    exit_code: Some(0),
                    ..CommandOutput::default()
                })
            },
            artifact: artifact.as_bytes().to_vec(),
            calls: Arc::default(),
            leaks: false,
            usable: true,
            signals: LimitSignals::default(),
        }
    }

    pub fn note(&self, call: impl Into<String>) {
        self.calls.lock().unwrap().push(call.into());
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl IsolationDriver for FakeDriver {
    fn tier(&self) -> IsolationTier {
        self.tier
    }

    async fn probe(&self) -> Result<(), SandboxError> {
        if self.usable {
            Ok(())
        } else {
            Err(SandboxError::Timeout("probe"))
        }
    }

    async fn launch(
        &self,
        _: &SandboxId,
        _: &ResourceLimits,
    ) -> Result<Box<dyn Sandbox>, SandboxError> {
        self.note("launch");
        Ok(Box::new(FakeSandbox {
            driver: self.clone(),
        }))
    }

    async fn sweep(&self) -> Result<Vec<String>, SandboxError> {
        Ok(Vec::new())
    }
}

#[async_trait]
impl Sandbox for FakeSandbox {
    fn origin(&self) -> &str {
        "restored"
    }

    async fn import(&self, _: Vec<u8>) -> Result<(), SandboxError> {
        self.driver.note("import");
        Ok(())
    }

    async fn open(&self, kind: ChannelKind) -> Result<Channel, SandboxError> {
        let (host, guest) = duplex(1 << 16);
        match kind {
            ChannelKind::Control => tokio::spawn(control_agent(guest, self.driver.clone())),
            ChannelKind::Egress => tokio::spawn(egress_agent(guest, self.driver.clone())),
        };
        let (reader, writer) = split(host);
        Ok(Channel {
            reader: Box::new(reader),
            writer: Box::new(writer),
            carrier: None,
        })
    }

    async fn stop(&mut self) -> Result<LimitSignals, SandboxError> {
        self.driver.note("stop");
        Ok(self.driver.signals)
    }

    async fn export(&mut self, _: &str, _: u64) -> Result<Exported, SandboxError> {
        self.driver.note("export");
        Ok(Exported::File(Untrusted::new(self.driver.artifact.clone())))
    }

    async fn destroy(
        &mut self,
        report: &(dyn Fn(TeardownStep) + Send + Sync),
    ) -> Result<(), SandboxError> {
        self.driver.note("destroy");
        if self.driver.leaks {
            report(TeardownStep::Terminated);
            return Err(SandboxError::Timeout("cleanup"));
        }
        TeardownStep::ALL.into_iter().for_each(report);
        Ok(())
    }
}

async fn control_agent(mut stream: DuplexStream, driver: FakeDriver) {
    let hello: Hello = read_frame(&mut stream, CONTROL_FRAME_LIMIT).await.unwrap();
    while let Ok(request) =
        read_frame::<control::Request, _>(&mut stream, CONTROL_FRAME_LIMIT).await
    {
        let outcome = match request.call {
            Call::Status => Outcome::Ready,
            Call::Stop => Outcome::Stopping,
            Call::RunCmd(command) => {
                driver.note(format!(
                    "run {} {}",
                    command.program,
                    command.args.join(" ")
                ));
                match (driver.respond)(&command) {
                    Some(output) => Outcome::Completed(output),
                    None => std::future::pending().await,
                }
            }
        };
        let response = control::Response {
            session: hello.session.clone(),
            id: request.id,
            outcome,
        };
        if write_frame(&mut stream, &response, CONTROL_FRAME_LIMIT)
            .await
            .is_err()
        {
            return;
        }
    }
}

async fn egress_agent(mut stream: DuplexStream, driver: FakeDriver) {
    let _: Grant = read_frame(&mut stream, EGRESS_FRAME_LIMIT).await.unwrap();
    write_frame(&mut stream, &Upbound::Ready, EGRESS_FRAME_LIMIT)
        .await
        .unwrap();
    while read_frame::<Downbound, _>(&mut stream, EGRESS_FRAME_LIMIT)
        .await
        .is_ok()
    {}
    driver.note("egress closed");
}

pub struct NoVault;

#[async_trait]
impl Vault for NoVault {
    async fn lease(&self, request: &LeaseRequest) -> Result<Lease, VaultError> {
        Err(VaultError::Unknown(request.credential.clone()))
    }
}

pub struct NoUpstream;

#[async_trait]
impl Upstream for NoUpstream {
    async fn send(&self, _: UpstreamRequest) -> Result<UpstreamResponse, UpstreamError> {
        Err(UpstreamError::Unreachable)
    }
}

pub fn harness_root() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../harness"))
}
