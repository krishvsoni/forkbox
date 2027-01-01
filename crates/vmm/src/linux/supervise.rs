use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use forkbox_protocol::control::LimitSignals;
use forkbox_protocol::sandbox::{
    CONTROL_PORT, EXPORT_PORT, HELPER_READY, HOST_SIGNALS, RENEW_PORT, UNCOUNTED,
};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

use super::bridge::connect;
use super::layout::Layout;
use super::shape::{Shape, prepare};
use super::teardown::wait_until_detached;
use super::witness::host_signals;
use super::{CONSOLE_VARIABLE, MACHINE, Role, Wall, snapshots};

const BOOT_DEADLINE: Duration = Duration::from_secs(20);
const POLL_INTERVAL: Duration = Duration::from_millis(5);

pub(crate) async fn run(
    layout: &Layout,
    wall: Wall,
    role: Role,
    shape: &Shape,
) -> anyhow::Result<()> {
    if role == Role::Template {
        bail!("a template is only built for a snapshot");
    }
    let used = wall.for_role(layout, role)?;
    prepare(layout, used, role, shape).await?;
    let restores = role == Role::Sandbox && used == Wall::MicroVm;
    let (snapshot, start) = if restores {
        match snapshots::obtain(layout, shape).await {
            Ok(name) => (Some(name), "restored".to_owned()),
            Err(error) => (None, format!("booted {error:#}")),
        }
    } else {
        (None, "booted".to_owned())
    };
    let mut machine = spawn(wall, used, role, snapshot.as_deref(), Stdio::null())?;
    let result = async {
        let socket = layout.socket(role);
        if snapshot.is_some() {
            wait_until_open(&socket, RENEW_PORT, &mut machine).await?;
            snapshots::renew(layout).await?;
        }
        let port = match role {
            Role::Export => EXPORT_PORT,
            Role::Sandbox | Role::Template => CONTROL_PORT,
        };
        wait_until_open(&socket, port, &mut machine).await?;
        snapshots::say(&format!("{HELPER_READY} {start}"));
        let lifetime = Duration::from_secs(shape.lifetime_secs);
        tokio::select! {
            () = owner_is_gone() => Ok(()),
            () = sleep(lifetime) => bail!("machine reached its lifetime"),
            status = machine.wait() => bail!("machine exited early: {}", status?),
        }
    }
    .await;
    machine.kill().await.ok();
    let signals = host_signals(layout, wall, role);
    snapshots::say(&signals_line(&signals));
    layout.cgroup(role).remove().await?;
    wait_until_detached(&layout.workspace()).await?;
    let jail = layout.jail(role);
    fs::remove_dir_all(&jail).with_context(|| format!("cannot remove {}", jail.display()))?;
    result
}

pub(crate) fn spawn(
    asked: Wall,
    used: Wall,
    role: Role,
    snapshot: Option<&str>,
    input: Stdio,
) -> anyhow::Result<Child> {
    let (asked, used) = (asked.name(), used.name());
    let mut arguments: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|argument| {
            if argument == super::RUN {
                MACHINE.into()
            } else if argument == asked {
                used.into()
            } else if argument == Role::Sandbox.name() {
                role.name().into()
            } else {
                argument
            }
        })
        .collect();
    if let Some(name) = snapshot {
        arguments.extend(["--snapshot".into(), name.into()]);
    }
    let mut command = Command::new(std::env::current_exe()?);
    command.args(arguments).env_clear();
    if let Some(value) = std::env::var_os(CONSOLE_VARIABLE) {
        command.env(CONSOLE_VARIABLE, value);
    }
    command
        .stdin(input)
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("cannot start the machine")
}

pub(crate) async fn wait_until_open(
    socket: &Path,
    port: u32,
    machine: &mut Child,
) -> anyhow::Result<()> {
    let answered = async {
        while connect(socket, port).await.is_err() {
            sleep(POLL_INTERVAL).await;
        }
    };
    tokio::select! {
        result = timeout(BOOT_DEADLINE, answered) => result.context("guest did not boot in time"),
        status = machine.wait() => bail!("machine exited during boot: {}", status?),
    }
}

fn signals_line(signals: &LimitSignals) -> String {
    let blocked_calls = if signals.calls_uncounted {
        UNCOUNTED.to_owned()
    } else {
        signals.blocked_calls.to_string()
    };
    format!(
        "{HOST_SIGNALS} {blocked_calls} {} {}",
        signals.process_limit, signals.memory_kills
    )
}

async fn owner_is_gone() {
    let mut stdin = tokio::io::stdin();
    let mut ignored = [0u8; 64];
    while matches!(stdin.read(&mut ignored).await, Ok(read) if read > 0) {}
}
