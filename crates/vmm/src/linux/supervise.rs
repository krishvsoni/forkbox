use std::fs;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use forkbox_protocol::microvm::{CONTROL_PORT, EXPORT_PORT, HELPER_READY};
use rustix::process::{Pid, Signal, kill_process};
use tokio::io::AsyncReadExt;
use tokio::process::Child;
use tokio::time::{Instant, sleep, timeout};

use super::bridge::connect;
use super::layout::{Layout, parse_id};
use super::machine::{Shape, prepare, spawn};
use super::{MACHINE, Role};

const BOOT_DEADLINE: Duration = Duration::from_secs(20);
const EXIT_DEADLINE: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

pub(crate) async fn run(layout: &Layout, role: Role, shape: &Shape) -> anyhow::Result<()> {
    if role == Role::Sandbox {
        remove_abandoned(layout, Duration::from_secs(shape.lifetime_secs) * 2)?;
    }
    prepare(layout, role, shape).await?;
    let mut machine = spawn()?;
    let result = async {
        wait_until_ready(layout, role, &mut machine).await?;
        println!("{HELPER_READY}");
        let lifetime = Duration::from_secs(shape.lifetime_secs);
        tokio::select! {
            () = owner_is_gone() => Ok(()),
            () = sleep(lifetime) => bail!("machine reached its lifetime"),
            status = machine.wait() => bail!("machine exited early: {}", status?),
        }
    }
    .await;
    machine.kill().await.ok();
    let jail = layout.jail(role);
    fs::remove_dir_all(&jail).with_context(|| format!("cannot remove {}", jail.display()))?;
    result
}

pub(crate) async fn destroy(layout: &Layout) -> anyhow::Result<()> {
    let deadline = Instant::now() + EXIT_DEADLINE;
    loop {
        let machines = processes(layout.id());
        if machines.is_empty() {
            break;
        }
        for pid in machines {
            let _ = kill_process(pid, Signal::KILL);
        }
        if Instant::now() >= deadline {
            bail!("machine does not exit");
        }
        sleep(POLL_INTERVAL).await;
    }
    for path in layout.leftovers() {
        fs::remove_dir_all(&path).with_context(|| format!("cannot remove {}", path.display()))?;
    }
    if !layout.leftovers().is_empty() {
        bail!("sandbox files are still present");
    }
    Ok(())
}

fn remove_abandoned(layout: &Layout, age: Duration) -> anyhow::Result<()> {
    let entries = [layout.root_of_sandboxes(), layout.jail_base()]
        .into_iter()
        .filter_map(|directory| fs::read_dir(directory).ok())
        .flat_map(Iterator::flatten);
    for entry in entries {
        let created = entry.metadata().and_then(|metadata| metadata.modified());
        let expired = created.is_ok_and(|time| time.elapsed().is_ok_and(|elapsed| elapsed > age));
        if expired {
            let path = entry.path();
            fs::remove_dir_all(&path)
                .with_context(|| format!("cannot remove {}", path.display()))?;
        }
    }
    Ok(())
}

async fn wait_until_ready(layout: &Layout, role: Role, machine: &mut Child) -> anyhow::Result<()> {
    let port = match role {
        Role::Sandbox => CONTROL_PORT,
        Role::Export => EXPORT_PORT,
    };
    let socket = layout.socket(role);
    let answered = async {
        while connect(&socket, port).await.is_err() {
            sleep(POLL_INTERVAL).await;
        }
    };
    tokio::select! {
        result = timeout(BOOT_DEADLINE, answered) => result.context("guest did not boot in time"),
        status = machine.wait() => bail!("machine exited during boot: {}", status?),
    }
}

async fn owner_is_gone() {
    let mut stdin = tokio::io::stdin();
    let mut ignored = [0u8; 64];
    while matches!(stdin.read(&mut ignored).await, Ok(read) if read > 0) {}
}

fn processes(sandbox: &str) -> Vec<Pid> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid = Pid::from_raw(entry.file_name().to_str()?.parse().ok()?)?;
            runs_machine(&entry.path(), sandbox).then_some(pid)
        })
        .collect()
}

fn runs_machine(process: &Path, sandbox: &str) -> bool {
    let Ok(command) = fs::read(process.join("cmdline")) else {
        return false;
    };
    let arguments: Vec<&[u8]> = command.split(|byte| *byte == 0).collect();
    let is_ours = |argument: &&[u8]| {
        parse_id(&String::from_utf8_lossy(argument)).is_ok_and(|id| id == sandbox)
    };
    arguments
        .first()
        .is_some_and(|program| program.ends_with(b"forkbox-vmm"))
        && arguments.contains(&MACHINE.as_bytes())
        && arguments.iter().any(is_ours)
}
