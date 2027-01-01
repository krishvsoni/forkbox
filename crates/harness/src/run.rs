mod publish;

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use forkbox_artifact::{ArtifactGate, Deliverable};
use forkbox_control::{ControlDaemon, RpcError};
use forkbox_core::denial::{ArtifactDenial, Witness};
use forkbox_core::event::{HostEvent, Stage};
use forkbox_core::identity::{OperatorId, RunId, RunIdentity, TenantId};
use forkbox_core::isolation::{IsolationTier, Trust};
use forkbox_core::secrets::SecretScanner;
use forkbox_core::telemetry::Telemetry;
use forkbox_egress::{Broker, EgressError, EgressSession, Leases, Upstream, Vault};
use forkbox_policy::{IsolationDenial, IsolationPolicy, IsolationRequest, PatchPolicy, PolicyGate};
use forkbox_protocol::export::RefusalCause;
use forkbox_sandbox::{
    ChannelKind, Exported, IsolationDriver, ResourceLimits, Sandbox, SandboxError, TeardownStep,
};
use thiserror::Error;
use tokio::time::timeout;

use crate::agent::{Agent, AgentError, Link};
use crate::config::{Config, Workflow};
use crate::guest_log::GuestLog;
use crate::placement::{NoPlacement, place};
use crate::planner::Planner;
use crate::skills::SkillLibrary;
use crate::source::{PackedSource, SourceError, pack};
use crate::target::PublishTarget;
use publish::Publisher;

pub use publish::Publication;

#[derive(Debug, Error)]
pub enum RunError {
    #[error(transparent)]
    Isolation(#[from] IsolationDenial),
    #[error(transparent)]
    Placement(#[from] NoPlacement),
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error("host setup failed: {0}")]
    Host(String),
    #[error(transparent)]
    Sandbox(#[from] SandboxError),
    #[error("control channel failed: {0}")]
    Control(#[from] RpcError),
    #[error(transparent)]
    Egress(#[from] EgressError),
    #[error(transparent)]
    Agent(#[from] AgentError),
    #[error("run passed its deadline")]
    Deadline,
    #[error("run was interrupted")]
    Interrupted,
    #[error("teardown failed: {teardown}; run result: {run}")]
    Teardown { teardown: SandboxError, run: String },
}

pub struct RunPlan {
    pub config: Config,
    pub workflow: Workflow,
    pub skills: SkillLibrary,
    pub tenant: TenantId,
    pub operator: OperatorId,
    pub trust: Trust,
    pub source: PathBuf,
    pub isolation: IsolationPolicy,
    pub patches: PatchPolicy,
    pub output_root: PathBuf,
    pub publish: Option<PublishTarget>,
}

pub struct Backends<'a> {
    pub drivers: Vec<&'a dyn IsolationDriver>,
    pub planner: &'a mut dyn Planner,
    pub vault: Arc<dyn Vault>,
    pub upstream: Arc<dyn Upstream>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Delivered { result: PathBuf, files: Vec<String> },
    Unchanged,
    Missing,
    Rejected { reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    pub command: String,
    pub passed: bool,
}

#[derive(Debug)]
pub struct RunReport {
    pub run: RunId,
    pub tier: IsolationTier,
    pub directory: PathBuf,
    pub summary: String,
    pub verification: Vec<Verification>,
    pub verdict: Verdict,
    pub publication: Option<Publication>,
}

struct Session<'a> {
    plan: &'a RunPlan,
    gate: PolicyGate,
    scanner: SecretScanner,
    telemetry: Telemetry,
    guest_log: GuestLog,
    broker: Arc<Broker>,
    link: Option<Link>,
}

struct Outcome {
    summary: String,
    verification: Vec<Verification>,
}

pub async fn execute(
    plan: &RunPlan,
    backends: Backends<'_>,
    interrupt: impl Future<Output = ()>,
) -> Result<RunReport, RunError> {
    let request = IsolationRequest {
        tenant: plan.tenant.as_str().to_owned(),
        workflow: plan.workflow.name.clone(),
        trust: plan.trust,
    };
    let isolation = plan.isolation.decide(&request)?;
    let driver = place(&backends.drivers, isolation.required_tier).await?;
    let host = |error: String| RunError::Host(error);
    let scanner = SecretScanner::new().map_err(|error| host(error.to_string()))?;
    for secret in backends.vault.standing_secrets() {
        scanner.learn(&secret);
    }
    let artifacts = ArtifactGate::new(
        plan.config.artifact.clone(),
        &plan.patches,
        request,
        scanner.clone(),
    );
    let source = pack(&plan.source, &plan.config.source)?;

    let identity = RunIdentity::new(plan.tenant.clone(), plan.operator.clone());
    let directory = plan.output_root.join(identity.run.as_str());
    std::fs::create_dir_all(&directory).map_err(|error| host(error.to_string()))?;
    let telemetry = Telemetry::create(&directory.join("host.jsonl"), identity.clone())
        .map_err(|error| host(error.to_string()))?;
    let guest_log = GuestLog::create(&directory.join("guest.untrusted.jsonl"))
        .map_err(|error| host(error.to_string()))?;
    telemetry.record(HostEvent::RunStarted {
        trust: plan.trust,
        tier: driver.tier(),
        required_tier: isolation.required_tier,
        reason: isolation.reason,
        model: backends.planner.model().to_owned(),
    });

    let mut session = Session {
        plan,
        gate: PolicyGate::new(
            plan.workflow.command_policy(&plan.config.commands),
            plan.skills.loadable(),
        ),
        scanner: scanner.clone(),
        telemetry: telemetry.clone(),
        guest_log,
        broker: Arc::new(Broker::new(
            plan.config.egress.clone(),
            Leases::new(
                Arc::clone(&backends.vault),
                scanner.clone(),
                telemetry.clone(),
            ),
            Arc::clone(&backends.upstream),
            telemetry.clone(),
        )),
        link: None,
    };

    let mut sandbox = launch(driver, &identity, &plan.config.resources, &telemetry).await?;

    tokio::pin!(interrupt);
    let deadline = Duration::from_secs(plan.config.agent.deadline_secs);
    let driven = tokio::select! {
        outcome = timeout(deadline, session.drive(sandbox.as_ref(), source, backends.planner)) => {
            outcome.unwrap_or(Err(RunError::Deadline))
        }
        () = &mut interrupt => Err(RunError::Interrupted),
    };
    if let Err(error) = &driven {
        fail(&telemetry, &error.to_string());
    }
    let exported = session
        .teardown(sandbox.as_mut(), driven.is_ok().then_some(&artifacts))
        .await;
    let exported = exported.map_err(|teardown| RunError::Teardown {
        teardown,
        run: match &driven {
            Ok(_) => "completed".to_owned(),
            Err(error) => error.to_string(),
        },
    })?;
    let outcome = driven?;
    let verdict = judge(
        exported,
        &artifacts,
        &plan.workflow.deliver,
        &directory,
        &telemetry,
    )?;
    telemetry.record(HostEvent::RunFinished);
    let mut report = RunReport {
        run: identity.run.clone(),
        tier: driver.tier(),
        directory: directory.clone(),
        summary: outcome.summary,
        verification: outcome.verification,
        verdict,
        publication: None,
    };
    if let Some(target) = &plan.publish {
        let publisher = Publisher {
            plan,
            target,
            driver,
            vault: backends.vault,
            upstream: backends.upstream,
            scanner,
            identity,
            directory,
        };
        report.publication = Some(publisher.publish(&report, interrupt).await?);
    }
    Ok(report)
}

impl Session<'_> {
    async fn drive(
        &mut self,
        sandbox: &dyn Sandbox,
        source: PackedSource,
        planner: &mut dyn Planner,
    ) -> Result<Outcome, RunError> {
        let telemetry = self.telemetry.clone();
        enter(&telemetry, Stage::Import);
        telemetry.record(HostEvent::SourceImported {
            files: source.files,
            skipped_symlinks: source.skipped_symlinks,
            excluded: source.excluded,
        });
        sandbox.import(source.archive).await?;
        let link = self.link.insert(
            connect(
                sandbox,
                &telemetry,
                &self.broker,
                self.plan.config.resources.lifetime(),
            )
            .await?,
        );
        let mut agent = Agent {
            gate: &self.gate,
            skills: &self.plan.skills,
            scanner: &self.scanner,
            telemetry: &telemetry,
            guest_log: &mut self.guest_log,
            link,
        };
        let workflow = &self.plan.workflow;
        if workflow.offline {
            agent.seal().await;
        }
        enter(&telemetry, Stage::Prepare);
        agent.workflow(&workflow.prepare).await?;
        enter(&telemetry, Stage::Agent);
        let summary = agent
            .converse(planner, self.plan.config.agent.max_turns)
            .await?;
        agent.seal().await;
        enter(&telemetry, Stage::Verify);
        let mut verification = Vec::new();
        for command in &workflow.verify {
            verification.push(Verification {
                command: format!("{} {}", command.program, command.args.join(" ")),
                passed: agent.workflow_command(command).await?,
            });
        }
        enter(&telemetry, Stage::Collect);
        agent.workflow(&workflow.collect).await?;
        Ok(Outcome {
            summary,
            verification,
        })
    }

    async fn teardown(
        &mut self,
        sandbox: &mut dyn Sandbox,
        artifacts: Option<&ArtifactGate<'_>>,
    ) -> Result<Exported, SandboxError> {
        let telemetry = self.telemetry.clone();
        enter(&telemetry, Stage::Stop);
        if let Some(link) = &mut self.link {
            let _ = link.control.stop().await;
        }
        let stopped = sandbox.stop().await.map(|signals| {
            if !signals.is_quiet() {
                telemetry.record(HostEvent::LimitsHit {
                    witness: Witness::Host,
                    blocked_calls: signals.blocked_calls,
                    process_limit: signals.process_limit,
                    memory_kills: signals.memory_kills,
                    open_file_limit: signals.open_file_limit,
                    calls_uncounted: signals.calls_uncounted,
                });
            }
        });

        enter(&telemetry, Stage::Revoke);
        if let Some(mut link) = self.link.take() {
            link.revoke().await;
        }

        let exported = match (stopped, artifacts) {
            (Ok(()), Some(artifacts)) => {
                enter(&telemetry, Stage::Export);
                sandbox
                    .export(&self.plan.workflow.artifact, artifacts.max_bytes())
                    .await
            }
            (Ok(()), None) => Ok(Exported::Missing),
            (Err(error), _) => Err(error),
        };

        enter(&telemetry, Stage::Terminate);
        let destroyed = sandbox
            .destroy(&|step| match step {
                TeardownStep::Terminated => enter(&telemetry, Stage::Wipe),
                TeardownStep::Wiped => enter(&telemetry, Stage::Confirm),
                TeardownStep::Confirmed => enter(&telemetry, Stage::Release),
                TeardownStep::Released => telemetry.record(HostEvent::SandboxDestroyed),
            })
            .await;
        if let Err(error) = &destroyed {
            telemetry.record(HostEvent::TeardownFailed {
                reason: error.to_string(),
            });
        }
        destroyed?;
        Ok(exported.unwrap_or_else(|error| Exported::Refused {
            cause: RefusalCause::Failed,
            reason: error.to_string(),
        }))
    }
}

async fn launch(
    driver: &dyn IsolationDriver,
    identity: &RunIdentity,
    limits: &ResourceLimits,
    telemetry: &Telemetry,
) -> Result<Box<dyn Sandbox>, RunError> {
    enter(telemetry, Stage::Launch);
    let began = Instant::now();
    let launched = driver.launch(&identity.sandbox, limits).await;
    let sandbox = launched.inspect_err(|error| fail(telemetry, &error.to_string()))?;
    if sandbox.orphans_removed() > 0 {
        telemetry.record(HostEvent::OrphansRemoved {
            sandboxes: sandbox.orphans_removed(),
        });
    }
    telemetry.record(HostEvent::SandboxReady {
        start: sandbox.origin().to_owned(),
        elapsed_ms: u64::try_from(began.elapsed().as_millis()).unwrap_or(u64::MAX),
    });
    Ok(sandbox)
}

async fn connect(
    sandbox: &dyn Sandbox,
    telemetry: &Telemetry,
    broker: &Arc<Broker>,
    lifetime: Duration,
) -> Result<Link, RunError> {
    let control = sandbox.open(ChannelKind::Control).await?;
    let egress = sandbox.open(ChannelKind::Egress).await?;
    let (daemon, session) = tokio::join!(
        ControlDaemon::connect(control.reader, control.writer, telemetry.clone()),
        EgressSession::start(
            egress.reader,
            egress.writer,
            Arc::clone(broker),
            lifetime,
            telemetry.clone(),
        )
    );
    Ok(Link {
        control: daemon?,
        egress: Some(session?),
        _control_carrier: control.carrier,
        egress_carrier: egress.carrier,
    })
}

fn judge(
    exported: Exported,
    artifacts: &ArtifactGate<'_>,
    kind: &Deliverable,
    directory: &std::path::Path,
    telemetry: &Telemetry,
) -> Result<Verdict, RunError> {
    let reject = |kind: ArtifactDenial, reason: String| {
        telemetry.record(HostEvent::ArtifactRejected {
            kind,
            reason: reason.clone(),
        });
        Ok(Verdict::Rejected { reason })
    };
    let artifact = match exported {
        Exported::File(artifact) => artifact,
        Exported::Missing => return Ok(Verdict::Missing),
        Exported::Refused { cause, reason } => {
            let kind = match cause {
                RefusalCause::UnsafePath => ArtifactDenial::UnsafePath,
                RefusalCause::NotAFile => ArtifactDenial::NotAFile,
                RefusalCause::TooLarge => ArtifactDenial::Oversized,
                RefusalCause::Failed => ArtifactDenial::ExportFailed,
            };
            return reject(kind, reason);
        }
    };
    let reviewed = match artifacts.review(artifact, kind) {
        Ok(reviewed) => reviewed,
        Err(rejection) => return reject(rejection.kind(), rejection.to_string()),
    };
    let content = reviewed.content.into_untrusted_inner();
    if reviewed.files.is_empty() {
        return Ok(Verdict::Unchanged);
    }
    let result = directory.join(kind.file_name());
    std::fs::write(&result, &content).map_err(|error| RunError::Host(error.to_string()))?;
    telemetry.record(HostEvent::ArtifactDelivered {
        bytes: content.len(),
        files: reviewed.files.clone(),
    });
    Ok(Verdict::Delivered {
        result,
        files: reviewed.files,
    })
}

fn enter(telemetry: &Telemetry, stage: Stage) {
    telemetry.record(HostEvent::StageEntered { stage });
}

fn fail(telemetry: &Telemetry, reason: &str) {
    telemetry.record(HostEvent::RunFailed {
        reason: reason.to_owned(),
    });
}
