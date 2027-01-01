use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use forkbox_protocol::control::{LimitSignals, event_count};
use rustix::process::{Resource, getrlimit};
use tokio::task::JoinHandle;
use tokio::time::sleep;

use super::AGENT_CGROUP;

const SAMPLE_INTERVAL: Duration = Duration::from_millis(20);

pub(super) struct Signals {
    blocked_calls: Option<Arc<AtomicU64>>,
    seen: LimitSignals,
}

impl Signals {
    pub(super) fn new(blocked_calls: Option<Arc<AtomicU64>>) -> Self {
        let mut signals = Self {
            blocked_calls,
            seen: LimitSignals::default(),
        };
        signals.seen = signals.total();
        signals
    }

    pub(super) fn take(&mut self) -> LimitSignals {
        let total = self.total();
        let fresh = total.since(&self.seen);
        self.seen = total;
        fresh
    }

    fn total(&self) -> LimitSignals {
        let blocked = self.blocked_calls.as_ref();
        LimitSignals {
            blocked_calls: blocked.map_or(0, |count| count.load(Ordering::Relaxed)),
            process_limit: counter("pids.events", "max"),
            memory_kills: counter("memory.events", "oom_kill"),
            open_file_limit: 0,
            calls_uncounted: false,
        }
    }
}

fn counter(file: &str, event: &str) -> u64 {
    let events = fs::read_to_string(Path::new(AGENT_CGROUP).join(file));
    events.map_or(0, |events| event_count(&events, event))
}

pub(super) struct DescriptorWatch {
    full: Arc<Mutex<BTreeSet<u32>>>,
    task: JoinHandle<()>,
}

impl DescriptorWatch {
    pub(super) fn start() -> Self {
        let full = Arc::new(Mutex::new(BTreeSet::new()));
        let found = Arc::clone(&full);
        let task = tokio::spawn(async move {
            let Some(limit) = getrlimit(Resource::Nofile).current else {
                return;
            };
            loop {
                let at_limit = processes_with(limit);
                found
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(at_limit);
                sleep(SAMPLE_INTERVAL).await;
            }
        });
        Self { full, task }
    }

    pub(super) fn finish(self) -> u64 {
        self.task.abort();
        let full = self.full.lock().unwrap_or_else(PoisonError::into_inner);
        full.len() as u64
    }
}

fn processes_with(open_files: u64) -> Vec<u32> {
    let running = fs::read_dir("/proc").into_iter().flatten().flatten();
    running
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|pid| {
            fs::metadata(format!("/proc/{pid}/fd")).is_ok_and(|table| table.len() >= open_files)
        })
        .collect()
}
