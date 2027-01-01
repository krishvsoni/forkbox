use std::fmt::Write;

use forkbox_core::event::HostEvent;

use crate::label;
use crate::records::Log;

pub fn timeline(logs: &[Log]) -> String {
    let mut page = String::new();
    for log in logs {
        let part = if log.publishing { "publish" } else { "run" };
        let _ = writeln!(page, "{part} {}", log.run);
        let start = log.entries.first().map_or(0, |entry| entry.at_ms);
        for entry in &log.entries {
            if let Some(line) = describe(&entry.event) {
                let elapsed = entry.at_ms.saturating_sub(start);
                let _ = writeln!(page, "  {elapsed:>8} ms  {line}");
            }
        }
        page.push('\n');
    }
    page
}

fn describe(event: &HostEvent) -> Option<String> {
    let line = match event {
        HostEvent::RunStarted { tier, trust, .. } => {
            format!("started as {tier}, trust {}", label(trust))
        }
        HostEvent::StageEntered { stage } => label(stage),
        HostEvent::SandboxReady { elapsed_ms, .. } => format!("  ready after {elapsed_ms} ms"),
        HostEvent::ActionDenied { .. } => "  denied: a command outside the rules".to_owned(),
        HostEvent::RpcRejected { kind, .. } => format!("  denied: rpc {}", label(kind)),
        HostEvent::EgressDenied { kind, .. } if kind.is_policy() => {
            format!("  denied: egress {}", label(kind))
        }
        HostEvent::EgressDenied { kind, .. } => format!("  failed: egress {}", label(kind)),
        HostEvent::CapabilityDenied { kind, .. } => {
            format!("  denied: capability {}", label(kind))
        }
        HostEvent::ArtifactRejected { kind, .. } if kind.is_policy() => {
            format!("  denied: artifact {}", label(kind))
        }
        HostEvent::ArtifactRejected { kind, .. } => format!("  failed: artifact {}", label(kind)),
        HostEvent::LimitsHit {
            witness,
            blocked_calls,
            process_limit,
            memory_kills,
            open_file_limit,
            ..
        } => format!(
            "  limits, seen by the {}: {blocked_calls} blocked calls, {process_limit} process \
             limit, {memory_kills} out of memory, {open_file_limit} open files",
            label(witness)
        ),
        HostEvent::OutputScrubbed { patterns } => format!("  {patterns} secrets scrubbed"),
        HostEvent::OrphansRemoved { sandboxes } => {
            format!("  {sandboxes} abandoned sandboxes removed")
        }
        HostEvent::CapabilityRevoked => "  network token revoked".to_owned(),
        HostEvent::CredentialReleased { revoked, .. } => {
            let fate = if *revoked { "revoked" } else { "forgotten" };
            format!("  a key was {fate}")
        }
        HostEvent::CredentialNotRevoked { .. } => "  a key was NOT revoked".to_owned(),
        HostEvent::ArtifactDelivered { files, .. } => {
            format!("  delivered {} untrusted files", files.len())
        }
        HostEvent::SandboxDestroyed => "destroyed, share freed".to_owned(),
        HostEvent::TeardownFailed { .. } => "CLEANUP FAILED".to_owned(),
        HostEvent::RunFailed { .. } => "  the run failed".to_owned(),
        HostEvent::RunFinished => "finished".to_owned(),
        _ => return None,
    };
    Some(line)
}
