use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use super::layout::Layout;

const MAX_ENTRIES: usize = 2000;
const KEPT_ENTRIES: usize = 1000;
const REMOVED: &str = "removed";
const STUCK: &str = "stuck";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Tally {
    pub removed: usize,
    pub stuck: usize,
}

pub(crate) fn note(layout: &Layout, was_removed: bool) {
    if let Err(error) = append(layout, was_removed) {
        eprintln!("cannot write the cleanup log: {error}");
    }
}

fn append(layout: &Layout, was_removed: bool) -> std::io::Result<()> {
    let path = layout.reaper_log();
    let past = read(layout)?;
    if past.lines().count() >= MAX_ENTRIES {
        let kept: Vec<&str> = past.lines().rev().take(KEPT_ENTRIES).collect();
        let kept: String = kept.iter().rev().map(|line| format!("{line}\n")).collect();
        fs::write(&path, kept)?;
    }
    let at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis());
    let outcome = if was_removed { REMOVED } else { STUCK };
    let mut log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)?;
    log.write_all(format!("{at_ms} {} {outcome}\n", layout.id()).as_bytes())
}

pub(crate) fn tally(layout: &Layout) -> std::io::Result<Tally> {
    let log = read(layout)?;
    let count = |outcome: &str| {
        log.lines()
            .filter(|line| line.rsplit(' ').next() == Some(outcome))
            .count()
    };
    Ok(Tally {
        removed: count(REMOVED),
        stuck: count(STUCK),
    })
}

fn read(layout: &Layout) -> std::io::Result<String> {
    match fs::read_to_string(layout.reaper_log()) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
        result => result,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn cleanups_are_counted_and_the_log_stays_small() {
        let root = std::env::temp_dir().join(format!("forkbox-reaper-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let layout = Layout::new(root.clone(), "sbx-0123456789abcdef".into());
        assert_eq!(tally(&layout).unwrap(), Tally::default());
        note(&layout, true);
        note(&layout, false);
        note(&layout, true);
        assert_eq!(
            tally(&layout).unwrap(),
            Tally {
                removed: 2,
                stuck: 1
            }
        );
        fs::write(layout.reaper_log(), "1 a removed\n".repeat(MAX_ENTRIES)).unwrap();
        note(&layout, false);
        let tally = tally(&layout).unwrap();
        assert_eq!((tally.removed, tally.stuck), (KEPT_ENTRIES, 1));
        fs::remove_dir_all(&root).unwrap();
    }
}
