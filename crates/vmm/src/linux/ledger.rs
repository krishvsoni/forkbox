use std::collections::BTreeMap;
use std::fs::{self, File, Permissions, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use anyhow::{Context, bail};

use super::layout::Layout;
use super::shape::{Shape, host_memory_mib};

const MAX_SANDBOXES: usize = 32;
const TURN: &str = "turn";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Share {
    pub cpus: u64,
    pub memory_mib: u64,
}

pub(crate) struct Ledger {
    directory: PathBuf,
}

pub(crate) struct Turn {
    _lock: File,
}

pub(crate) struct Reservation {
    _lock: File,
}

impl Ledger {
    pub(crate) fn open(layout: &Layout) -> anyhow::Result<Self> {
        let directory = layout.ledger();
        fs::create_dir_all(&directory)?;
        fs::set_permissions(&directory, Permissions::from_mode(0o700))?;
        Ok(Self { directory })
    }

    pub(crate) fn take_turn(&self) -> anyhow::Result<Turn> {
        let lock = File::create(self.directory.join(TURN))?;
        lock.lock().context("cannot lock the quota ledger")?;
        Ok(Turn { _lock: lock })
    }

    pub(crate) fn reserve(
        &self,
        _turn: &Turn,
        id: &str,
        share: Share,
    ) -> anyhow::Result<Reservation> {
        let held: Vec<Share> = self.entries()?.into_values().collect();
        admit(&held, share, capacity()?)?;
        let mut entry = File::create_new(self.directory.join(id))
            .context("this sandbox already holds a share")?;
        entry.lock()?;
        write!(entry, "{} {}", share.cpus, share.memory_mib)?;
        entry.sync_all()?;
        Ok(Reservation { _lock: entry })
    }

    pub(crate) fn release(&self, id: &str) -> anyhow::Result<()> {
        match fs::remove_file(self.directory.join(id)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    pub(crate) fn is_owned(&self, id: &str) -> anyhow::Result<bool> {
        let entry = match File::open(self.directory.join(id)) {
            Ok(entry) => entry,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        match entry.try_lock() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => Err(error.into()),
        }
    }

    pub(crate) fn entries(&self) -> anyhow::Result<BTreeMap<String, Share>> {
        let mut entries = BTreeMap::new();
        for entry in fs::read_dir(&self.directory)?.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == TURN {
                continue;
            }
            let mut text = String::new();
            File::open(entry.path())?.read_to_string(&mut text)?;
            let share = match text.split_once(' ') {
                Some((cpus, memory_mib)) => Share {
                    cpus: cpus.parse().unwrap_or_default(),
                    memory_mib: memory_mib.parse().unwrap_or_default(),
                },
                None => Share::default(),
            };
            entries.insert(name, share);
        }
        Ok(entries)
    }
}

impl Share {
    pub(crate) fn of(shape: &Shape) -> Self {
        Self {
            cpus: u64::from(shape.cpus),
            memory_mib: u64::from(shape.kernel_memory_mib()),
        }
    }
}

fn capacity() -> anyhow::Result<Share> {
    Ok(Share {
        cpus: std::thread::available_parallelism()?.get() as u64,
        memory_mib: host_memory_mib()? / 4 * 3,
    })
}

fn admit(held: &[Share], asked: Share, capacity: Share) -> anyhow::Result<()> {
    if held.is_empty() {
        return Ok(());
    }
    if held.len() >= MAX_SANDBOXES {
        bail!("this machine is full: {MAX_SANDBOXES} sandboxes are running");
    }
    let cpus: u64 = held.iter().map(|share| share.cpus).sum();
    let memory_mib: u64 = held.iter().map(|share| share.memory_mib).sum();
    for (name, used, wanted, total) in [
        ("CPUs", cpus, asked.cpus, capacity.cpus),
        (
            "MiB of memory",
            memory_mib,
            asked.memory_mib,
            capacity.memory_mib,
        ),
    ] {
        let free = total.saturating_sub(used);
        if wanted > free {
            bail!(
                "this machine is full: the sandbox needs {wanted} {name} and {free} of {total} are free"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    const HOST: Share = Share {
        cpus: 8,
        memory_mib: 6000,
    };

    fn share(cpus: u64, memory_mib: u64) -> Share {
        Share { cpus, memory_mib }
    }

    #[test]
    fn the_host_is_never_overcommitted() {
        let held = [share(2, 2816), share(2, 2816)];
        assert!(admit(&held[..1], held[1], HOST).is_ok());
        let error = admit(&held, held[0], HOST).unwrap_err().to_string();
        assert!(
            error.contains("needs 2816 MiB of memory and 368"),
            "{error}"
        );
        let error = admit(&[share(7, 10)], share(2, 10), HOST).unwrap_err();
        assert!(error.to_string().contains("CPUs"), "{error}");
        let many = [share(0, 1); MAX_SANDBOXES];
        assert!(admit(&many, share(0, 1), HOST).is_err());
    }

    #[test]
    fn an_idle_small_machine_still_runs_one_sandbox() {
        assert!(admit(&[], share(2, 1536), share(1, 700)).is_ok());
    }

    #[test]
    fn a_share_is_owned_until_its_holder_is_gone() {
        let root = std::env::temp_dir().join(format!("forkbox-ledger-{}", std::process::id()));
        let layout = Layout::new(root.clone(), "sbx-0123456789abcdef".into());
        let ledger = Ledger::open(&layout).unwrap();
        let turn = ledger.take_turn().unwrap();
        let held = ledger.reserve(&turn, layout.id(), share(1, 64)).unwrap();
        assert!(ledger.is_owned(layout.id()).unwrap());
        assert!(ledger.reserve(&turn, layout.id(), share(1, 64)).is_err());
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(2);
        while ledger.is_owned(layout.id()).unwrap() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!ledger.is_owned(layout.id()).unwrap());
        assert_eq!(ledger.entries().unwrap()[layout.id()], share(1, 64));
        ledger.release(layout.id()).unwrap();
        ledger.release(layout.id()).unwrap();
        assert!(ledger.entries().unwrap().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }
}
