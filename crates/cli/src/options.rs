use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "forkbox",
    version,
    about = "Run coding agents behind a layered containment boundary"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    #[command(about = "Run one agent task in one disposable sandbox")]
    Run(RunOptions),
}

#[derive(Args)]
pub struct RunOptions {
    #[arg(long, help = "Source tree to copy into the sandbox")]
    pub source: PathBuf,
    #[arg(long, help = "What the agent should do")]
    pub task: String,
    #[arg(long, default_value = "patch")]
    pub workflow: String,
    #[arg(
        long,
        default_value = "harness",
        help = "Folder with policies, workflows and skills"
    )]
    pub harness: PathBuf,
    #[arg(long, default_value = "runs", help = "Folder for run records")]
    pub output: PathBuf,
    #[arg(long, help = "Replay a JSON plan instead of calling Claude")]
    pub script: Option<PathBuf>,
}
