mod bridge;
mod jail;
mod layout;
mod machine;
mod supervise;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

use layout::Layout;
use machine::Shape;

#[derive(Parser)]
#[command(
    name = "forkbox-vmm",
    version,
    about = "Owns the virtual machines of one sandbox"
)]
struct Cli {
    #[arg(long)]
    root: PathBuf,
    #[arg(long, value_parser = layout::parse_id)]
    id: String,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Role {
    Sandbox,
    Export,
}

#[derive(Subcommand)]
enum Command {
    Run {
        role: Role,
        #[command(flatten)]
        shape: Shape,
    },
    #[command(hide = true)]
    Machine {
        role: Role,
        #[command(flatten)]
        shape: Shape,
    },
    Connect {
        role: Role,
        port: u32,
    },
    Destroy,
}

pub(crate) const MACHINE: &str = "machine";

pub(crate) fn main() -> ExitCode {
    let cli = Cli::parse();
    let layout = Layout::new(cli.root, cli.id);
    let result = match &cli.command {
        Command::Machine { role, shape } => machine::become_machine(&layout, *role, shape),
        command => supervised(&layout, command),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

fn supervised(layout: &Layout, command: &Command) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        match command {
            Command::Run { role, shape } => supervise::run(layout, *role, shape).await,
            Command::Connect { role, port } => bridge::stdio(&layout.socket(*role), *port).await,
            Command::Destroy => supervise::destroy(layout).await,
            Command::Machine { .. } => Ok(()),
        }
    });
    runtime.shutdown_background();
    result
}
