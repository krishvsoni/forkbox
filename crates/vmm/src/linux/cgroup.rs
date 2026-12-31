use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::time::{Instant, sleep};

const HIERARCHY: &str = "/sys/fs/cgroup";
const PARENT: &str = "/sys/fs/cgroup/forkbox";
const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
const CPU_PERIOD_US: u64 = 100_000;
const EMPTY_DEADLINE: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(5);

pub(crate) struct Limits {
    pub cpus: u8,
    pub memory_mib: u32,
    pub pids: u32,
}

pub(crate) struct Cgroup {
    path: PathBuf,
}

impl Cgroup {
    pub(crate) fn new(name: &str) -> Self {
        Self {
            path: Path::new(PARENT).join(name),
        }
    }

    pub(crate) fn check() -> anyhow::Result<()> {
        let offered = fs::read_to_string(format!("{HIERARCHY}/cgroup.controllers"))
            .context("cgroup v2 is not mounted")?;
        for controller in CONTROLLERS {
            if !offered.split_whitespace().any(|name| name == controller) {
                bail!("cgroup controller {controller} is missing");
            }
        }
        Ok(())
    }

    pub(crate) fn create(&self, limits: &Limits) -> anyhow::Result<()> {
        Self::check()?;
        fs::create_dir_all(PARENT)?;
        let enable = CONTROLLERS.map(|name| format!("+{name}")).join(" ");
        for directory in [HIERARCHY, PARENT] {
            fs::write(format!("{directory}/cgroup.subtree_control"), &enable)
                .context("cannot enable cgroup controllers")?;
        }
        fs::create_dir(&self.path).context("cgroup already exists")?;
        let memory = u64::from(limits.memory_mib) << 20;
        let quota = u64::from(limits.cpus) * CPU_PERIOD_US;
        self.set("memory.max", &memory.to_string())?;
        self.set("pids.max", &limits.pids.to_string())?;
        self.set("cpu.max", &format!("{quota} {CPU_PERIOD_US}"))?;
        match fs::write(self.path.join("memory.swap.max"), "0") {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    pub(crate) fn join(&self) -> anyhow::Result<()> {
        self.set("cgroup.procs", "0")
    }

    pub(crate) async fn remove(&self) -> anyhow::Result<()> {
        let deadline = Instant::now() + EMPTY_DEADLINE;
        while self.path.exists() {
            let _ = fs::write(self.path.join("cgroup.kill"), "1");
            if fs::remove_dir(&self.path).is_ok() {
                break;
            }
            if Instant::now() >= deadline {
                bail!("processes are still running in the sandbox");
            }
            sleep(POLL_INTERVAL).await;
        }
        Ok(())
    }

    pub(crate) fn remove_abandoned(age: Duration) {
        for entry in fs::read_dir(PARENT).into_iter().flatten().flatten() {
            let created = entry.metadata().and_then(|metadata| metadata.modified());
            if created.is_ok_and(|time| time.elapsed().is_ok_and(|elapsed| elapsed > age)) {
                let _ = fs::remove_dir(entry.path());
            }
        }
    }

    fn set(&self, file: &str, value: &str) -> anyhow::Result<()> {
        fs::write(self.path.join(file), value).with_context(|| format!("cannot set {file}"))
    }
}
