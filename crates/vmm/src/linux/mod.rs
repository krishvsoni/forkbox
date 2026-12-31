mod bridge;
mod cgroup;
mod container;
mod jail;
mod layout;
mod machine;
mod mounts;
mod privileges;
mod shape;
mod supervise;
mod syscalls;
mod user_kernel;

use std::path::PathBuf;
use std::process::{Child, ExitCode, Stdio};

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use rustix::thread::UnshareFlags;

use layout::Layout;
use shape::Shape;

#[derive(Parser)]
#[command(
    name = "forkbox-vmm",
    version,
    about = "Owns the machines and containers of one sandbox"
)]
struct Cli {
    #[arg(long)]
    root: PathBuf,
    #[arg(long, value_parser = layout::parse_id)]
    id: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Role {
    Sandbox,
    Export,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Wall {
    Process,
    Container,
    UserSpaceKernel,
    MicroVm,
}

#[derive(Subcommand)]
enum Command {
    Check {
        wall: Wall,
    },
    Run {
        wall: Wall,
        role: Role,
        #[command(flatten)]
        shape: Shape,
    },
    #[command(hide = true)]
    Machine {
        wall: Wall,
        role: Role,
        #[command(flatten)]
        shape: Shape,
    },
    #[command(hide = true)]
    Contained {
        wall: Wall,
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
pub(crate) const CONTAINED: &str = "contained";
pub(crate) const ROOTFS: &str = "rootfs.squashfs";
pub(crate) const CONSOLE_VARIABLE: &str = "FORKBOX_CONSOLE";

pub(crate) fn main() -> ExitCode {
    match dispatch(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error:#}");
            ExitCode::FAILURE
        }
    }
}

fn dispatch(cli: Cli) -> anyhow::Result<()> {
    if let Command::Check { wall } = cli.command {
        let layout = Layout::new(cli.root, String::new());
        return match wall {
            Wall::Process | Wall::Container => container::check(&layout, wall),
            Wall::UserSpaceKernel => user_kernel::check(&layout),
            Wall::MicroVm => machine::check(&layout),
        };
    }
    let layout = Layout::new(cli.root, cli.id.context("--id is required")?);
    let mut command = cli.command;
    if let Command::Run { shape, .. }
    | Command::Machine { shape, .. }
    | Command::Contained { shape, .. } = &mut command
    {
        shape.fit()?;
    }
    match &command {
        Command::Machine { wall, role, shape } => match wall {
            Wall::Process | Wall::Container => container::become_container(&layout, *role),
            Wall::UserSpaceKernel => user_kernel::become_host(&layout, *role),
            Wall::MicroVm => machine::become_machine(&layout, *role, shape),
        },
        Command::Contained { wall, role, shape } => match wall {
            Wall::UserSpaceKernel => user_kernel::become_kernel(&layout, *role, shape),
            wall => container::become_contained(&layout, *wall, *role, shape),
        },
        command => supervised(&layout, command),
    }
}

#[allow(deprecated)]
pub(crate) fn leave_host(input: Stdio) -> anyhow::Result<Child> {
    rustix::thread::unshare(
        UnshareFlags::NEWNS
            | UnshareFlags::NEWPID
            | UnshareFlags::NEWNET
            | UnshareFlags::NEWIPC
            | UnshareFlags::NEWUTS
            | UnshareFlags::NEWCGROUP,
    )
    .context("cannot leave the host namespaces")?;
    let arguments = std::env::args_os().skip(1).map(|argument| {
        if argument == MACHINE {
            CONTAINED.into()
        } else {
            argument
        }
    });
    std::process::Command::new(std::env::current_exe()?)
        .args(arguments)
        .stdin(input)
        .spawn()
        .context("cannot start the sandbox")
}

fn supervised(layout: &Layout, command: &Command) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        match command {
            Command::Run { wall, role, shape } => supervise::run(layout, *wall, *role, shape).await,
            Command::Connect { role, port } => bridge::stdio(&layout.socket(*role), *port).await,
            Command::Destroy => supervise::destroy(layout).await,
            Command::Check { .. } | Command::Machine { .. } | Command::Contained { .. } => Ok(()),
        }
    });
    runtime.shutdown_background();
    result
}
