mod options;
mod report;
mod tiers;

use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use clap::Parser;
use forkbox_core::identity::{OperatorId, TenantId};
use forkbox_egress::{HttpsUpstream, Keyring, Source};
use forkbox_harness::{
    Backends, Briefing, Config, GIT_CREDENTIAL, Planner, Publication, PublishTarget, RunPlan,
    RunReport, ScriptedPlanner, SkillLibrary, Verdict, Workflow, execute,
};
use forkbox_policy::{IsolationPolicy, PatchPolicy};
use forkbox_sandbox::{IsolationDriver, LocalDriver, LocalSettings, Wall};

use options::{Cli, Command, RunOptions};

const TENANT: &str = "local";
const ACCOUNT_VARIABLES: [&str; 3] = ["SUDO_USER", "USER", "USERNAME"];
const GIT_TOKEN_VARIABLE: &str = "FORKBOX_GIT_TOKEN";

#[tokio::main]
async fn main() -> ExitCode {
    let options = match Cli::parse().command {
        Command::Run(options) => *options,
        Command::Tiers(options) => return finish(tiers::show(&options).await),
        Command::Sweep(options) => return finish(tiers::sweep(&options).await),
        Command::Report(options) => return finish(report::show(&options).await),
    };
    match run(options).await {
        Ok(report) => {
            print(&report);
            let verified = report.verification.iter().all(|check| check.passed);
            let published = matches!(report.publication, None | Some(Publication::Pushed { .. }));
            match report.verdict {
                Verdict::Delivered { .. } | Verdict::Unchanged if verified && published => {
                    ExitCode::SUCCESS
                }
                _ => ExitCode::from(2),
            }
        }
        Err(error) => {
            eprintln!("forkbox: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn finish(result: anyhow::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("forkbox: {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(options: RunOptions) -> anyhow::Result<RunReport> {
    let publish = match (&options.publish, &options.branch) {
        (Some(url), Some(branch)) => Some(PublishTarget::parse(url, &options.base, branch)?),
        _ => None,
    };
    let mut config = Config::load(&options.harness.join("policies").join("default.toml"))?;
    let rego = |name: &str| {
        let path = options.harness.join("policies").join(name);
        std::fs::read_to_string(&path).with_context(|| format!("cannot read {}", path.display()))
    };
    let isolation = IsolationPolicy::parse("isolation.rego", rego("isolation.rego")?)?;
    let patches = PatchPolicy::parse("patch.rego", rego("patch.rego")?)?;
    let workflow = format!("{}.toml", options.workflow);
    let workflow = Workflow::load(&options.harness.join("workflows").join(workflow))?;
    let skills = SkillLibrary::load(&options.harness.join("skills"))?.only(&workflow.skills)?;
    if publish.is_some() {
        config
            .credentials
            .entry(GIT_CREDENTIAL.into())
            .or_insert_with(|| Source::Variable(GIT_TOKEN_VARIABLE.into()));
    }
    let vault = Keyring::load(&config.credentials)?;
    let drivers = local_drivers(&config.isolation);

    let mut planner: Box<dyn Planner> = match &options.script {
        Some(path) => {
            let script = std::fs::read_to_string(path)
                .with_context(|| format!("cannot read {}", path.display()))?;
            Box::new(ScriptedPlanner::parse(&script)?)
        }
        None => {
            let briefing = Briefing::compose(&workflow, &skills, &options.task);
            let variable = |name: &str| std::env::var(name).ok();
            config
                .model
                .planner(options.model.as_deref(), variable, briefing)?
        }
    };
    let plan = RunPlan {
        config,
        workflow,
        skills,
        tenant: TenantId::parse(TENANT)?,
        operator: operator().context("cannot tell who is running this; set USER")?,
        trust: options.trust.into(),
        source: options.source,
        isolation,
        patches,
        output_root: options.output,
        publish,
    };
    let backends = Backends {
        drivers: drivers
            .iter()
            .map(|driver| driver as &dyn IsolationDriver)
            .collect(),
        planner: planner.as_mut(),
        vault: Arc::new(vault),
        upstream: Arc::new(HttpsUpstream::new()?),
    };
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    Ok(execute(&plan, backends, interrupt).await?)
}

fn operator() -> Option<OperatorId> {
    ACCOUNT_VARIABLES
        .iter()
        .filter_map(|variable| std::env::var(variable).ok())
        .find_map(|name| OperatorId::parse(&name).ok())
}

fn local_drivers(settings: &LocalSettings) -> [LocalDriver; 4] {
    Wall::ALL.map(|wall| LocalDriver::new(settings, wall))
}

fn print(report: &RunReport) {
    println!("run       {}", report.run);
    println!("isolation {}", report.tier);
    println!("records   {}", report.directory.display());
    for check in &report.verification {
        let result = if check.passed { "passed" } else { "FAILED" };
        println!("verify    {} {result}", check.command);
    }
    match &report.verdict {
        Verdict::Delivered { result, files } => {
            println!(
                "result    {} (untrusted, review before using)",
                result.display()
            );
            println!("files     {}", files.join(", "));
        }
        Verdict::Unchanged => println!("result    no changes"),
        Verdict::Missing => println!("result    missing"),
        Verdict::Rejected { reason } => println!("result    rejected: {reason}"),
    }
    match &report.publication {
        Some(Publication::Pushed { repository, branch }) => {
            println!("published {branch} on {repository}, review it before merging");
        }
        Some(Publication::Skipped { reason }) => println!("published no: {reason}"),
        Some(Publication::Failed { reason }) => println!("published FAILED: {reason}"),
        None => {}
    }
    if !report.summary.is_empty() {
        println!("agent     {:?}", report.summary);
    }
}
