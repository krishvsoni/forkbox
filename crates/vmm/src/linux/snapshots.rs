use std::collections::hash_map::DefaultHasher;
use std::fs::{self, File, OpenOptions, Permissions};
use std::hash::{Hash, Hasher};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail};
use forkbox_hypervisor::Snapshot;
use forkbox_protocol::sandbox::{RENEW_PORT, RENEWED, Renewal};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::time::timeout;

use super::bridge::connect;
use super::layout::Layout;
use super::machine::KERNEL;
use super::shape::{Shape, prepare};
use super::supervise::{spawn, wait_until_open};
use super::{CONSOLE_VARIABLE, ROOTFS, Role, Wall};

const KEPT: usize = 3;
const MEMORY: &str = "memory";
const STATE: &str = "state";
const SAVE_DEADLINE: Duration = Duration::from_secs(30);
const RENEW_DEADLINE: Duration = Duration::from_secs(10);

pub(crate) async fn obtain(layout: &Layout, shape: &Shape) -> anyhow::Result<String> {
    if std::env::var_os(CONSOLE_VARIABLE).is_some() {
        bail!("the console is on");
    }
    let key = key(layout, shape)?;
    let base = layout.snapshots();
    fs::create_dir_all(&base)?;
    fs::set_permissions(&base, Permissions::from_mode(0o700))?;
    let turn = File::create(base.join("turn"))?;
    turn.lock()?;
    if layout.snapshot(&key).is_dir() {
        return Ok(key);
    }
    let draft = base.join("draft");
    if draft.exists() {
        fs::remove_dir_all(&draft)?;
    }
    fs::create_dir(&draft)?;
    let built = build(layout, shape, "draft").await;
    clear_template(layout).await?;
    if let Err(error) = built {
        fs::remove_dir_all(&draft)?;
        return Err(error);
    }
    prune(&base)?;
    fs::rename(&draft, layout.snapshot(&key))?;
    Ok(key)
}

async fn build(layout: &Layout, shape: &Shape, name: &str) -> anyhow::Result<()> {
    prepare(layout, Wall::MicroVm, Role::Template, shape).await?;
    let mut machine = spawn(
        Wall::MicroVm,
        Wall::MicroVm,
        Role::Template,
        Some(name),
        Stdio::piped(),
    )?;
    let mut order = machine.stdin.take().context("the template has no input")?;
    let socket = layout.socket(Role::Template);
    wait_until_open(&socket, RENEW_PORT, &mut machine).await?;
    order.write_all(b"\n").await?;
    let status = timeout(SAVE_DEADLINE, machine.wait())
        .await
        .context("the snapshot took too long")??;
    if !status.success() {
        bail!("the template machine ended with {status}");
    }
    Ok(())
}

async fn clear_template(layout: &Layout) -> anyhow::Result<()> {
    layout.cgroup(Role::Template).remove().await?;
    let jail = layout.jail(Role::Template);
    if jail.exists() {
        fs::remove_dir_all(jail)?;
    }
    Ok(())
}

fn prune(base: &std::path::Path) -> anyhow::Result<()> {
    let mut saved: Vec<(SystemTime, PathBuf)> = fs::read_dir(base)?
        .flatten()
        .filter(|entry| entry.path().is_dir() && entry.file_name() != "draft")
        .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
        .collect();
    saved.sort();
    let excess = (saved.len() + 1).saturating_sub(KEPT);
    for (_, path) in saved.into_iter().take(excess) {
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

pub(crate) fn create(layout: &Layout, name: &str) -> anyhow::Result<Snapshot> {
    let file = |part: &str| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(layout.snapshot(name).join(part))
    };
    Ok(Snapshot {
        memory: file(MEMORY)?,
        state: file(STATE)?,
    })
}

pub(crate) fn open(layout: &Layout, name: &str) -> anyhow::Result<Snapshot> {
    let file = |part: &str| File::open(layout.snapshot(name).join(part));
    Ok(Snapshot {
        memory: file(MEMORY).context("the snapshot is gone")?,
        state: file(STATE).context("the snapshot is gone")?,
    })
}

pub(crate) async fn renew(layout: &Layout) -> anyhow::Result<()> {
    let mut renewal = Renewal {
        seed: [0; 64],
        unix_nanos: 0,
    };
    File::open("/dev/urandom")?.read_exact(&mut renewal.seed)?;
    let exchange = async {
        let mut stream = connect(&layout.socket(Role::Sandbox), RENEW_PORT).await?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
        renewal.unix_nanos = u64::try_from(now.as_nanos())?;
        stream.write_all(&renewal.encode()).await?;
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer).await?;
        if answer.trim() != RENEWED {
            bail!("the restored machine did not renew itself");
        }
        Ok(())
    };
    timeout(RENEW_DEADLINE, exchange)
        .await
        .context("the restored machine does not answer")?
}

fn key(layout: &Layout, shape: &Shape) -> anyhow::Result<String> {
    let mut hasher = DefaultHasher::new();
    fs::read_to_string("/proc/sys/kernel/random/boot_id")?.hash(&mut hasher);
    for path in [
        std::env::current_exe()?,
        layout.asset(KERNEL),
        layout.asset(ROOTFS),
    ] {
        let metadata = fs::metadata(&path)?;
        (
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
        )
            .hash(&mut hasher);
    }
    shape.boot_arguments(Role::Template).hash(&mut hasher);
    (shape.cpus, shape.workspace_mib).hash(&mut hasher);
    Ok(format!("{:016x}", hasher.finish()))
}

pub(crate) fn parse_name(raw: &str) -> Result<String, String> {
    let plain = raw.bytes().all(|byte| byte.is_ascii_alphanumeric());
    if plain && !raw.is_empty() {
        Ok(raw.to_owned())
    } else {
        Err("not a snapshot name".into())
    }
}

pub(crate) fn wait_for_order() -> std::io::Result<()> {
    std::io::stdin().read_exact(&mut [0u8; 1])
}

pub(crate) fn say(line: &str) {
    let mut output = std::io::stdout();
    let _ = writeln!(output, "{line}").and_then(|()| output.flush());
}
