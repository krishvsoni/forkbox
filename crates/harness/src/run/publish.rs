use std::collections::BTreeSet;
use std::time::Duration;

use forkbox_core::identity::SandboxId;
use forkbox_egress::EgressPolicy;
use forkbox_policy::{CommandPolicy, CommandProposal, CommandRule, Phase};
use tar::{Builder, Header};

use super::*;
use crate::target::PublishTarget;

const CHECKOUT: &str = "checkout";
const PATCH: &str = "approved.diff";
const DEADLINE: Duration = Duration::from_secs(300);
const SUBCOMMANDS: [&str; 6] = ["init", "fetch", "checkout", "apply", "commit", "push"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Publication {
    Pushed { repository: String, branch: String },
    Skipped { reason: &'static str },
    Failed { reason: String },
}

pub(super) struct Publisher<'a> {
    pub plan: &'a RunPlan,
    pub target: &'a PublishTarget,
    pub driver: &'a dyn IsolationDriver,
    pub vault: Arc<dyn Vault>,
    pub upstream: Arc<dyn Upstream>,
    pub scanner: SecretScanner,
    pub identity: RunIdentity,
    pub directory: PathBuf,
}

impl Publisher<'_> {
    pub(super) async fn publish(
        self,
        report: &RunReport,
        interrupt: impl Future<Output = ()>,
    ) -> Result<Publication, RunError> {
        let skip = |reason| Ok(Publication::Skipped { reason });
        if self.plan.workflow.deliver != Deliverable::Patch {
            return skip("only a patch can become a branch");
        }
        if report.verification.iter().any(|check| !check.passed) {
            return skip("a check failed");
        }
        let Verdict::Delivered { result, .. } = &report.verdict else {
            return skip("there is no accepted patch");
        };
        let host = |error: std::io::Error| RunError::Host(error.to_string());
        let patch = std::fs::read(result).map_err(host)?;
        self.push(&patch, interrupt).await
    }

    async fn push(
        self,
        patch: &[u8],
        interrupt: impl Future<Output = ()>,
    ) -> Result<Publication, RunError> {
        let host = |error: std::io::Error| RunError::Host(error.to_string());
        let identity = RunIdentity {
            sandbox: SandboxId::generate(),
            ..self.identity.clone()
        };
        let telemetry =
            Telemetry::create(&self.directory.join("publish.host.jsonl"), identity.clone())
                .map_err(host)?;
        let policy = EgressPolicy {
            routes: vec![self.target.route()],
        };
        let leases = Leases::new(self.vault, self.scanner.clone(), telemetry.clone());
        let mut session = Session {
            plan: self.plan,
            gate: PolicyGate::new(
                publishing_commands(&self.plan.config.commands),
                BTreeSet::new(),
            ),
            scanner: self.scanner,
            telemetry: telemetry.clone(),
            guest_log: GuestLog::create(&self.directory.join("publish.guest.untrusted.jsonl"))
                .map_err(host)?,
            broker: Arc::new(Broker::new(
                policy,
                leases,
                self.upstream,
                telemetry.clone(),
            )),
            link: None,
        };
        enter(&telemetry, Stage::Launch);
        let launched = self
            .driver
            .launch(&identity.sandbox, &self.plan.config.resources)
            .await;
        let mut sandbox = launched.inspect_err(|error| fail(&telemetry, &error.to_string()))?;
        let commands = commands(self.target, &self.identity.run);
        let pushed = tokio::select! {
            outcome = timeout(DEADLINE, session.push_branch(sandbox.as_ref(), patch, &commands)) => {
                outcome.unwrap_or(Err(RunError::Deadline))
            }
            () = interrupt => Err(RunError::Interrupted),
        };
        if let Err(error) = &pushed {
            fail(&telemetry, &error.to_string());
        }
        session
            .teardown(sandbox.as_mut(), None)
            .await
            .map_err(|teardown| RunError::Teardown {
                teardown,
                run: "publishing".to_owned(),
            })?;
        match pushed {
            Ok(()) => {
                telemetry.record(HostEvent::BranchPublished {
                    repository: self.target.repository(),
                    branch: self.target.branch().to_owned(),
                });
                Ok(Publication::Pushed {
                    repository: self.target.repository(),
                    branch: self.target.branch().to_owned(),
                })
            }
            Err(RunError::Interrupted) => Err(RunError::Interrupted),
            Err(error) => Ok(Publication::Failed {
                reason: error.to_string(),
            }),
        }
    }
}

impl Session<'_> {
    async fn push_branch(
        &mut self,
        sandbox: &dyn Sandbox,
        patch: &[u8],
        commands: &[CommandProposal],
    ) -> Result<(), RunError> {
        let telemetry = self.telemetry.clone();
        enter(&telemetry, Stage::Import);
        let archive = pack_patch(patch).map_err(|error| RunError::Host(error.to_string()))?;
        sandbox.import(archive).await?;
        let link = self
            .link
            .insert(connect(sandbox, &telemetry, &self.broker, DEADLINE).await?);
        let mut agent = Agent {
            gate: &self.gate,
            skills: &self.plan.skills,
            scanner: &self.scanner,
            telemetry: &telemetry,
            guest_log: &mut self.guest_log,
            link,
        };
        enter(&telemetry, Stage::Publish);
        for command in commands {
            if !agent.workflow_command(command).await? {
                let step = command.args.first().cloned().unwrap_or_default();
                return Err(AgentError::WorkflowFailed(format!("git {step}")).into());
            }
        }
        Ok(())
    }
}

fn publishing_commands(shared: &CommandPolicy) -> CommandPolicy {
    CommandPolicy {
        rules: vec![CommandRule {
            program: "git".into(),
            phases: vec![Phase::Install],
            subcommands: SUBCOMMANDS.map(Into::into).into(),
        }],
        ..shared.clone()
    }
}

fn commands(target: &PublishTarget, run: &RunId) -> Vec<CommandProposal> {
    let url = target.guest_url();
    let base = target.base_reference();
    let patch = format!("../{PATCH}");
    let message = format!("Apply the patch from forkbox {run}");
    let refspec = format!("HEAD:refs/heads/{}", target.branch());
    let git = |cwd: &str, args: &[&str]| CommandProposal {
        program: "git".into(),
        args: args.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd: cwd.to_owned(),
        stdin: None,
    };
    vec![
        git("", &["init", "--quiet", CHECKOUT]),
        git(CHECKOUT, &["fetch", "--quiet", "--depth", "1", &url, &base]),
        git(CHECKOUT, &["checkout", "--quiet", "--detach", "FETCH_HEAD"]),
        git(CHECKOUT, &["apply", "--index", &patch]),
        git(CHECKOUT, &["commit", "--quiet", "--message", &message]),
        git(CHECKOUT, &["push", "--quiet", &url, &refspec]),
    ]
}

fn pack_patch(patch: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut header = Header::new_gnu();
    header.set_size(patch.len() as u64);
    header.set_mode(0o644);
    let mut builder = Builder::new(Vec::new());
    builder.append_data(&mut header, PATCH, patch)?;
    builder.into_inner()
}
