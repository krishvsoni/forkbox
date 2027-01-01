use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};
use forkbox_core::isolation::Trust;

#[derive(Parser)]
#[command(
    name = "forkbox",
    version,
    about = "Run AI agents on things you do not trust, in a disposable sandbox"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    #[command(about = "Run one agent task in one disposable sandbox")]
    Run(Box<RunOptions>),
    #[command(about = "Compare the isolation tiers and show which ones work here")]
    Tiers(PolicyOptions),
    #[command(about = "Remove sandboxes that a crash left behind, then free their share")]
    Sweep(PolicyOptions),
    #[command(about = "Show denials, limits and cleanup health from the host records")]
    Report(ReportOptions),
}

#[derive(Args)]
pub struct RunOptions {
    #[arg(long, help = "Source tree to copy into the sandbox")]
    pub source: PathBuf,
    #[arg(long, help = "What the agent should do")]
    pub task: String,
    #[arg(
        long,
        value_enum,
        default_value = "hostile",
        help = "How far you trust the code; the policy turns this into an isolation tier"
    )]
    pub trust: TrustLevel,
    #[arg(long, default_value = "patch")]
    pub workflow: String,
    #[arg(
        long,
        default_value_os_t = harness(),
        help = "Folder with policies, workflows and skills"
    )]
    pub harness: PathBuf,
    #[arg(long, default_value = "runs", help = "Folder for run records")]
    pub output: PathBuf,
    #[arg(
        long,
        conflicts_with = "script",
        value_name = "PROVIDER[:MODEL]",
        help = "Model that drives the agent, for example openai or xai:grok-4.7; providers are set in default.toml"
    )]
    pub model: Option<String>,
    #[arg(long, help = "Replay a JSON plan instead of calling a model")]
    pub script: Option<PathBuf>,
    #[arg(
        long,
        requires = "branch",
        value_name = "URL",
        help = "Push an accepted patch to this https repository; the key comes from cred_git_rw, or from FORKBOX_GIT_TOKEN"
    )]
    pub publish: Option<String>,
    #[arg(
        long,
        requires = "publish",
        help = "New branch to create when publishing"
    )]
    pub branch: Option<String>,
    #[arg(long, default_value = "main", help = "Branch the new one starts from")]
    pub base: String,
}

#[derive(Args)]
pub struct ReportOptions {
    #[arg(long, default_value = "runs", help = "Folder with run records")]
    pub records: PathBuf,
    #[arg(long, help = "Show one run step by step")]
    pub run: Option<String>,
    #[arg(long, value_enum, default_value = "text")]
    pub format: ReportFormat,
    #[command(flatten)]
    pub policy: PolicyOptions,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    Text,
    Json,
    Prometheus,
}

#[derive(Args)]
pub struct PolicyOptions {
    #[arg(long, default_value_os_t = harness(), help = "Folder with the policies")]
    pub harness: PathBuf,
}

fn harness() -> PathBuf {
    std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .ok()
        .and_then(|program| Some(program.parent()?.parent()?.join("harness")))
        .filter(|installed| installed.is_dir())
        .unwrap_or_else(|| "harness".into())
}

#[derive(Clone, Copy, ValueEnum)]
pub enum TrustLevel {
    #[value(help = "Your own code, run with the programs installed on this machine")]
    Own,
    #[value(help = "Code you vouch for")]
    Trusted,
    #[value(help = "Code from outside that you do not expect to attack you")]
    Untrusted,
    #[value(help = "Code that may try to break out")]
    Hostile,
}

impl From<TrustLevel> for Trust {
    fn from(level: TrustLevel) -> Self {
        match level {
            TrustLevel::Own => Self::Own,
            TrustLevel::Trusted => Self::Trusted,
            TrustLevel::Untrusted => Self::Untrusted,
            TrustLevel::Hostile => Self::Hostile,
        }
    }
}
