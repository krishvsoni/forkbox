use std::collections::BTreeSet;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use forkbox_protocol::sandbox::TeardownStep;
use rustix::process::{Pid, Signal, kill_process};
use tokio::time::{Instant, sleep};

use super::layout::{Layout, parse_id};
use super::ledger::{Ledger, Turn};
use super::{MACHINE, RUN, Role, reaper_log};

const EXIT_DEADLINE: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

pub(crate) async fn destroy(
    layout: &Layout,
    mut report: impl FnMut(TeardownStep),
) -> anyhow::Result<()> {
    terminate(layout).await?;
    report(TeardownStep::Terminated);
    wipe(layout)?;
    report(TeardownStep::Wiped);
    confirm(layout)?;
    report(TeardownStep::Confirmed);
    Ledger::open(layout)?.release(layout.id())?;
    report(TeardownStep::Released);
    Ok(())
}

pub(crate) fn announce(step: TeardownStep) {
    let mut output = std::io::stdout();
    let _ = writeln!(output, "{}", step.name()).and_then(|()| output.flush());
}

pub(crate) async fn sweep(
    layout: &Layout,
    ledger: &Ledger,
    _turn: &Turn,
) -> anyhow::Result<Vec<String>> {
    let mut swept = Vec::new();
    for id in known(layout, ledger)? {
        if id == layout.id() || ledger.is_owned(&id)? {
            continue;
        }
        let orphan = layout.of(&id);
        match destroy(&orphan, |_| ()).await {
            Ok(()) => {
                reaper_log::note(&orphan, true);
                swept.push(id);
            }
            Err(error) => {
                reaper_log::note(&orphan, false);
                eprintln!("cannot sweep {id}: {error:#}");
            }
        }
    }
    Ok(swept)
}

pub(crate) fn known(layout: &Layout, ledger: &Ledger) -> anyhow::Result<BTreeSet<String>> {
    let mut known: BTreeSet<String> = ledger.entries()?.into_keys().collect();
    for directory in [layout.root_of_sandboxes(), layout.jail_base()] {
        for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
            known.extend(Layout::id_in(&entry.file_name().to_string_lossy()));
        }
    }
    Ok(known)
}

async fn terminate(layout: &Layout) -> anyhow::Result<()> {
    let deadline = Instant::now() + EXIT_DEADLINE;
    loop {
        let running = processes(layout.id());
        if running.is_empty() {
            break;
        }
        for pid in running {
            let _ = kill_process(pid, Signal::KILL);
        }
        if Instant::now() >= deadline {
            bail!("machine does not exit");
        }
        sleep(POLL_INTERVAL).await;
    }
    for role in Role::ALL {
        layout.cgroup(role).remove().await?;
    }
    wait_until_detached(&layout.workspace()).await
}

fn wipe(layout: &Layout) -> anyhow::Result<()> {
    for path in layout.leftovers() {
        fs::remove_dir_all(&path).with_context(|| format!("cannot remove {}", path.display()))?;
    }
    Ok(())
}

fn confirm(layout: &Layout) -> anyhow::Result<()> {
    if !layout.leftovers().is_empty() {
        bail!("sandbox files are still present");
    }
    if !processes(layout.id()).is_empty() {
        bail!("sandbox processes are still running");
    }
    if Role::ALL.iter().any(|role| layout.cgroup(*role).exists()) {
        bail!("sandbox limits are still in place");
    }
    Ok(())
}

pub(crate) async fn wait_until_detached(disk: &Path) -> anyhow::Result<()> {
    let deadline = Instant::now() + EXIT_DEADLINE;
    while is_attached(disk) {
        if Instant::now() >= deadline {
            bail!("workspace disk is still attached");
        }
        sleep(POLL_INTERVAL).await;
    }
    Ok(())
}

fn is_attached(disk: &Path) -> bool {
    fs::read_dir("/sys/block")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|device| fs::read_to_string(device.path().join("loop/backing_file")).ok())
        .any(|backing| Path::new(backing.trim_end()) == disk)
}

fn processes(sandbox: &str) -> Vec<Pid> {
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let pid = Pid::from_raw(entry.file_name().to_str()?.parse().ok()?)?;
            runs_sandbox(&entry.path(), sandbox).then_some(pid)
        })
        .collect()
}

fn runs_sandbox(process: &Path, sandbox: &str) -> bool {
    let Ok(command) = fs::read(process.join("cmdline")) else {
        return false;
    };
    let arguments: Vec<&[u8]> = command.split(|byte| *byte == 0).collect();
    let is_ours = |argument: &&[u8]| {
        parse_id(&String::from_utf8_lossy(argument)).is_ok_and(|id| id == sandbox)
    };
    let owns_machine = |argument: &&[u8]| [RUN, MACHINE].map(str::as_bytes).contains(argument);
    arguments
        .first()
        .is_some_and(|program| program.ends_with(b"forkbox-vmm"))
        && arguments.iter().any(owns_machine)
        && arguments.iter().any(is_ours)
}
