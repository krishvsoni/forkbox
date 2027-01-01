use std::collections::{BTreeMap, BTreeSet};

use forkbox_core::denial::{ArtifactDenial, CapabilityDenial, EgressDenial, RpcDenial, Witness};
use forkbox_core::event::{HostEvent, Stage};
use serde::Serialize;

use crate::records::{Entry, Log};

const WORTH_A_LOOK: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Boundary {
    Command,
    Rpc,
    Limits,
    Egress,
    Capability,
    Artifact,
}

#[derive(Debug, Default, Serialize)]
pub struct Denials {
    pub commands: u64,
    pub rpc: BTreeMap<RpcDenial, u64>,
    pub egress: BTreeMap<EgressDenial, u64>,
    pub capability: BTreeMap<CapabilityDenial, u64>,
    pub artifact: BTreeMap<ArtifactDenial, u64>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LimitCounts {
    pub runs_without_call_counts: u64,
    pub blocked_calls: u64,
    pub process_limit: u64,
    pub memory_kills: u64,
    pub open_file_limit: u64,
}

#[derive(Debug, Default, Serialize)]
pub struct Cleanup {
    pub revoked_before_tests: u64,
    pub revoked_at_stop: u64,
    pub keys_revoked: u64,
    pub keys_left_to_expire: u64,
    pub disks_wiped: u64,
    pub sandboxes_destroyed: u64,
    pub failed: u64,
    pub orphans_removed_at_launch: u64,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct Health {
    pub running: u64,
    pub abandoned: u64,
    pub removed: u64,
    pub stuck: u64,
}

#[derive(Debug, Serialize)]
pub struct StageTiming {
    pub stage: Stage,
    pub times: usize,
    pub median_ms: u64,
    pub slowest_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct Suspicion {
    pub run: String,
    pub boundaries: Vec<Boundary>,
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub runs: usize,
    pub not_cleaned_up: u64,
    pub damaged_records: u64,
    pub denials: Denials,
    pub host_limits: LimitCounts,
    pub guest_limits: LimitCounts,
    pub scrubbed_patterns: u64,
    pub failed_requests: u64,
    pub failed_exports: u64,
    pub cleanup: Cleanup,
    pub stages: Vec<StageTiming>,
    pub worth_a_look: Vec<Suspicion>,
    pub machine: Option<Health>,
}

pub fn summarize(logs: &[Log], machine: Option<Health>) -> Report {
    let mut report = Report {
        machine,
        ..Report::default()
    };
    let mut boundaries: BTreeMap<&str, BTreeSet<Boundary>> = BTreeMap::new();
    let mut durations: BTreeMap<Stage, Vec<u64>> = BTreeMap::new();
    for log in logs {
        report.not_cleaned_up += u64::from(!log.is_cleaned_up());
        report.damaged_records += u64::from(!log.intact);
        let crossed = boundaries.entry(&log.run).or_default();
        let mut stage = None;
        for entry in &log.entries {
            if let HostEvent::StageEntered { stage: entered } = entry.event {
                stage = Some(entered);
            }
            crossed.extend(report.count(&entry.event, stage));
        }
        for (stage, elapsed) in stage_durations(&log.entries) {
            durations.entry(stage).or_default().push(elapsed);
        }
    }
    report.runs = boundaries.len();
    report.worth_a_look = boundaries
        .into_iter()
        .filter(|(_, crossed)| crossed.len() >= WORTH_A_LOOK)
        .map(|(run, crossed)| Suspicion {
            run: run.to_owned(),
            boundaries: crossed.into_iter().collect(),
        })
        .collect();
    report.stages = durations.into_iter().map(timing).collect();
    report
}

impl Report {
    fn count(&mut self, event: &HostEvent, stage: Option<Stage>) -> Option<Boundary> {
        let denials = &mut self.denials;
        let cleanup = &mut self.cleanup;
        match event {
            HostEvent::ActionDenied { .. } => {
                denials.commands += 1;
                return Some(Boundary::Command);
            }
            HostEvent::RpcRejected { kind, .. } => {
                *denials.rpc.entry(*kind).or_default() += 1;
                return Some(Boundary::Rpc);
            }
            HostEvent::EgressDenied { kind, .. } if kind.is_policy() => {
                *denials.egress.entry(*kind).or_default() += 1;
                return Some(Boundary::Egress);
            }
            HostEvent::EgressDenied { .. } => self.failed_requests += 1,
            HostEvent::CapabilityDenied { kind, .. } => {
                *denials.capability.entry(*kind).or_default() += 1;
                return Some(Boundary::Capability);
            }
            HostEvent::ArtifactRejected { kind, .. } if kind.is_policy() => {
                *denials.artifact.entry(*kind).or_default() += 1;
                return Some(Boundary::Artifact);
            }
            HostEvent::ArtifactRejected { .. } => self.failed_exports += 1,
            HostEvent::LimitsHit {
                witness,
                blocked_calls,
                process_limit,
                memory_kills,
                open_file_limit,
                calls_uncounted,
            } => {
                let (limits, boundary) = match witness {
                    Witness::Host => (&mut self.host_limits, Some(Boundary::Limits)),
                    Witness::Guest => (&mut self.guest_limits, None),
                };
                limits.runs_without_call_counts += u64::from(*calls_uncounted);
                let hits = [blocked_calls, process_limit, memory_kills, open_file_limit];
                let was_hit = hits.iter().any(|count| **count > 0);
                add(&mut limits.blocked_calls, *blocked_calls);
                add(&mut limits.process_limit, *process_limit);
                add(&mut limits.memory_kills, *memory_kills);
                add(&mut limits.open_file_limit, *open_file_limit);
                return boundary.filter(|_| was_hit);
            }
            HostEvent::OutputScrubbed { patterns } => {
                self.scrubbed_patterns += *patterns as u64;
            }
            HostEvent::OrphansRemoved { sandboxes } => {
                cleanup.orphans_removed_at_launch += *sandboxes as u64;
            }
            HostEvent::CapabilityRevoked if stage == Some(Stage::Revoke) => {
                cleanup.revoked_at_stop += 1;
            }
            HostEvent::CapabilityRevoked => cleanup.revoked_before_tests += 1,
            HostEvent::CredentialReleased { revoked: true, .. } => cleanup.keys_revoked += 1,
            HostEvent::CredentialReleased { .. } | HostEvent::CredentialNotRevoked { .. } => {
                cleanup.keys_left_to_expire += 1;
            }
            HostEvent::StageEntered {
                stage: Stage::Confirm,
            } => cleanup.disks_wiped += 1,
            HostEvent::SandboxDestroyed => cleanup.sandboxes_destroyed += 1,
            HostEvent::TeardownFailed { .. } => cleanup.failed += 1,
            _ => {}
        }
        None
    }
}

fn add(total: &mut u64, more: u64) {
    *total = total.saturating_add(more);
}

pub(crate) fn stage_durations(entries: &[Entry]) -> Vec<(Stage, u64)> {
    let mut finished = Vec::new();
    let mut current: Option<(Stage, u64)> = None;
    for entry in entries {
        let next = match &entry.event {
            HostEvent::StageEntered { stage } => Some((*stage, entry.at_ms)),
            HostEvent::SandboxDestroyed | HostEvent::TeardownFailed { .. } => None,
            _ => continue,
        };
        if let Some((stage, since)) = current {
            finished.push((stage, entry.at_ms.saturating_sub(since)));
        }
        current = next;
    }
    finished
}

fn timing((stage, mut elapsed): (Stage, Vec<u64>)) -> StageTiming {
    elapsed.sort_unstable();
    StageTiming {
        stage,
        times: elapsed.len(),
        median_ms: elapsed.get(elapsed.len() / 2).copied().unwrap_or_default(),
        slowest_ms: elapsed.last().copied().unwrap_or_default(),
    }
}
