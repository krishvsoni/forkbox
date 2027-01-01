use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, ErrorKind};
use std::path::{Path, PathBuf};

use forkbox_core::event::HostEvent;
use serde::Deserialize;
use thiserror::Error;

const HOST_LOGS: [(&str, bool); 2] = [("host.jsonl", false), ("publish.host.jsonl", true)];

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("there are no records of run {0}")]
    UnknownRun(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct Entry {
    pub sequence: u64,
    pub at_ms: u64,
    #[serde(flatten)]
    pub event: HostEvent,
}

#[derive(Debug, Clone)]
pub struct Log {
    pub run: String,
    pub publishing: bool,
    pub entries: Vec<Entry>,
    pub intact: bool,
}

impl Log {
    pub fn is_cleaned_up(&self) -> bool {
        let gone = |entry: &Entry| matches!(entry.event, HostEvent::SandboxDestroyed);
        self.entries.iter().any(gone)
    }
}

pub fn load(root: &Path, only: Option<&str>) -> Result<Vec<Log>, ReportError> {
    let failed = |path: &Path, source: io::Error| ReportError::Read {
        path: path.to_owned(),
        source,
    };
    let mut logs = Vec::new();
    for folder in fs::read_dir(root).map_err(|error| failed(root, error))? {
        let folder = folder.map_err(|error| failed(root, error))?;
        let Ok(run) = folder.file_name().into_string() else {
            continue;
        };
        if only.is_some_and(|only| only != run) {
            continue;
        }
        for (name, publishing) in HOST_LOGS {
            let path = folder.path().join(name);
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if is_absent(&error) => continue,
                Err(error) => return Err(failed(&path, error)),
            };
            let (entries, intact) = read(file).map_err(|error| failed(&path, error))?;
            logs.push(Log {
                run: run.clone(),
                publishing,
                entries,
                intact,
            });
        }
    }
    match only {
        Some(run) if logs.is_empty() => Err(ReportError::UnknownRun(run.to_owned())),
        _ => {
            logs.sort_by_key(|log| log.entries.first().map(|entry| entry.at_ms));
            Ok(logs)
        }
    }
}

fn is_absent(error: &io::Error) -> bool {
    matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

fn read(file: File) -> io::Result<(Vec<Entry>, bool)> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut intact = true;
    for line in BufReader::new(file).split(b'\n') {
        match serde_json::from_slice::<Entry>(&line?) {
            Ok(entry) => {
                let expected = entries.last().map_or(1, |last| last.sequence + 1);
                intact &= entry.sequence == expected;
                entries.push(entry);
            }
            Err(_) => intact = false,
        }
    }
    intact &= !entries.is_empty();
    Ok((entries, intact))
}
