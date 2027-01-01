mod bridge;
mod cgroup;
mod container;
mod guard;
mod jail;
mod layout;
mod ledger;
mod machine;
mod mounts;
mod privileges;
mod reaper_log;
mod shape;
mod snapshots;
mod supervise;
mod teardown;
mod user_kernel;
mod witness;

use std::path::PathBuf;
use std::process::{Child, ExitCode, Stdio};

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use forkbox_protocol::sandbox::{
    CONTAINER_WALL, EXPORT_MODE, MICRO_VM_WALL, PROCESS_WALL, SANDBOX_MODE, TEMPLATE_MODE,
    USER_SPACE_KERNEL_WALL,
};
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
    Template,
}

impl Role {
    pub(crate) const ALL: [Self; 3] = [Self::Sandbox, Self::Export, Self::Template];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Sandbox => SANDBOX_MODE,
            Self::Export => EXPORT_MODE,
            Self::Template => TEMPLATE_MODE,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Wall {
    Process,
    Container,
    UserSpaceKernel,
    MicroVm,
}

impl Wall {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Process => PROCESS_WALL,
            Self::Container => CONTAINER_WALL,
            Self::UserSpaceKernel => USER_SPACE_KERNEL_WALL,
            Self::MicroVm => MICRO_VM_WALL,
        }
    }

    pub(crate) fn for_role(self, layout: &Layout, role: Role) -> anyhow::Result<Self> {
        let shares_host_kernel = matches!(self, Self::Process | Self::Container);
        if role != Role::Export || !shares_host_kernel {
            return Ok(self);
        }
        if machine::check(layout).is_ok() {
            return Ok(Self::MicroVm);
        }
        user_kernel::check(layout)
            .context("no helper machine can read the result disk")
            .map(|()| Self::UserSpaceKernel)
    }
}

#[derive(Subcommand)]
enum Command {
    Check {
        wall: Wall,
    },
    Hold {
        #[command(flatten)]
        shape: Shape,
    },
    Sweep,
    Health,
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
        #[arg(long, value_parser = snapshots::parse_name)]
        snapshot: Option<String>,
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

pub(crate) const RUN: &str = "run";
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
            Wall::Process | Wall::Container => {
                wall.for_role(&layout, Role::Export)?;
                container::check(&layout, wall)
            }
            Wall::UserSpaceKernel => user_kernel::check(&layout),
            Wall::MicroVm => machine::check(&layout),
        };
    }
    if let Command::Sweep | Command::Health = cli.command {
        let layout = Layout::new(cli.root, String::new());
        return supervised(&layout, &cli.command);
    }
    let layout = Layout::new(cli.root, cli.id.context("--id is required")?);
    let mut command = cli.command;
    if let Command::Hold { shape }
    | Command::Run { shape, .. }
    | Command::Machine { shape, .. }
    | Command::Contained { shape, .. } = &mut command
    {
        shape.fit()?;
    }
    match &command {
        Command::Machine {
            wall,
            role,
            snapshot,
            shape,
        } => match wall {
            Wall::Process | Wall::Container => container::become_container(&layout, *role),
            Wall::UserSpaceKernel => user_kernel::become_host(&layout, *role),
            Wall::MicroVm => machine::become_machine(&layout, *role, shape, snapshot.as_deref()),
        },
        Command::Contained { wall, role, shape } => match wall {
            Wall::UserSpaceKernel => user_kernel::become_kernel(&layout, *role, shape),
            wall => container::become_contained(&layout, *wall, *role, shape),
        },
        command => supervised(&layout, command),
    }
}

#[allow(deprecated)]
pub(crate) fn leave_host(input: Stdio, output: Stdio) -> anyhow::Result<Child> {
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
        .stdout(output)
        .spawn()
        .context("cannot start the sandbox")
}

fn supervised(layout: &Layout, command: &Command) -> anyhow::Result<()> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = runtime.block_on(async {
        match command {
            Command::Run { wall, role, shape } => supervise::run(layout, *wall, *role, shape).await,
            Command::Connect { role, port } => bridge::stdio(&layout.socket(*role), *port).await,
            Command::Hold { shape } => guard::hold(layout, shape).await,
            Command::Sweep => guard::sweep_all(layout).await,
            Command::Health => guard::health(layout),
            Command::Destroy => guard::destroy_now(layout).await,
            Command::Check { .. } | Command::Machine { .. } | Command::Contained { .. } => Ok(()),
        }
    });
    runtime.shutdown_background();
    result
}
