#![allow(clippy::unwrap_used)]

use std::path::Path;

use forkbox_core::denial::{ArtifactDenial, CapabilityDenial, EgressDenial, RpcDenial, Witness};
use forkbox_core::event::{HostEvent, Stage};
use forkbox_core::identity::{OperatorId, RunIdentity, TenantId};
use forkbox_core::telemetry::Telemetry;
use forkbox_report::{Boundary, Health, ReportError, load, prometheus, summarize, text, timeline};

const HOSTILE: &str = "evil\u{1b}[2J\"} 9";

fn record(root: &Path, events: Vec<HostEvent>) -> String {
    let tenant = TenantId::parse("local").unwrap();
    let identity = RunIdentity::new(tenant, OperatorId::parse("dev").unwrap());
    let run = identity.run.to_string();
    let folder = root.join(&run);
    std::fs::create_dir(&folder).unwrap();
    let telemetry = Telemetry::create(&folder.join("host.jsonl"), identity).unwrap();
    events.into_iter().for_each(|event| telemetry.record(event));
    run
}

fn enter(stage: Stage) -> HostEvent {
    HostEvent::StageEntered { stage }
}

fn limits(witness: Witness, blocked_calls: u64) -> HostEvent {
    HostEvent::LimitsHit {
        witness,
        blocked_calls,
        process_limit: 1,
        memory_kills: 2,
        open_file_limit: 0,
        calls_uncounted: false,
    }
}

fn egress(kind: EgressDenial) -> HostEvent {
    HostEvent::EgressDenied {
        kind,
        method: HOSTILE.into(),
        target: HOSTILE.into(),
        reason: HOSTILE.into(),
    }
}

fn hostile_run() -> Vec<HostEvent> {
    let reason = || HOSTILE.to_owned();
    vec![
        enter(Stage::Launch),
        HostEvent::OrphansRemoved { sandboxes: 2 },
        enter(Stage::Agent),
        HostEvent::ActionDenied {
            action: reason(),
            reason: reason(),
        },
        HostEvent::RpcRejected {
            kind: RpcDenial::BrokenProtocol,
            reason: reason(),
        },
        egress(EgressDenial::Tunnel),
        egress(EgressDenial::Tunnel),
        egress(EgressDenial::PrivateAddress),
        egress(EgressDenial::UpstreamFailed),
        HostEvent::CapabilityDenied {
            kind: CapabilityDenial::Replayed,
            reason: reason(),
        },
        limits(Witness::Guest, 40),
        HostEvent::OutputScrubbed { patterns: 3 },
        enter(Stage::Seal),
        HostEvent::CapabilityRevoked,
        HostEvent::CredentialReleased {
            credential: "cred_pkg_ro".into(),
            revoked: true,
        },
        enter(Stage::Verify),
        enter(Stage::Stop),
        limits(Witness::Host, 7),
        enter(Stage::Revoke),
        enter(Stage::Terminate),
        enter(Stage::Wipe),
        enter(Stage::Confirm),
        enter(Stage::Release),
        HostEvent::SandboxDestroyed,
        HostEvent::ArtifactRejected {
            kind: ArtifactDenial::UnsafePath,
            reason: reason(),
        },
        HostEvent::RunFinished,
    ]
}

#[test]
fn the_four_metrics_come_from_host_records() {
    let root = tempfile::tempdir().unwrap();
    let hostile = record(root.path(), hostile_run());
    record(
        root.path(),
        vec![
            enter(Stage::Launch),
            limits(Witness::Guest, 5),
            egress(EgressDenial::Destination),
            enter(Stage::Revoke),
            HostEvent::CapabilityRevoked,
        ],
    );
    let logs = load(root.path(), None).unwrap();
    let report = summarize(&logs, None);

    assert_eq!(report.runs, 2);
    assert_eq!(report.denials.commands, 1);
    assert_eq!(report.denials.rpc[&RpcDenial::BrokenProtocol], 1);
    assert_eq!(report.denials.egress[&EgressDenial::Tunnel], 2);
    assert_eq!(report.denials.egress[&EgressDenial::PrivateAddress], 1);
    assert!(
        !report
            .denials
            .egress
            .contains_key(&EgressDenial::UpstreamFailed)
    );
    assert_eq!(report.failed_requests, 1);
    assert_eq!(report.denials.capability[&CapabilityDenial::Replayed], 1);
    assert_eq!(report.denials.artifact[&ArtifactDenial::UnsafePath], 1);
    assert_eq!(report.host_limits.blocked_calls, 7);
    assert_eq!(report.guest_limits.blocked_calls, 45);
    assert_eq!(report.scrubbed_patterns, 3);
    assert_eq!(report.cleanup.revoked_before_tests, 1);
    assert_eq!(report.cleanup.revoked_at_stop, 1);
    assert_eq!(report.cleanup.keys_revoked, 1);
    assert_eq!(report.cleanup.disks_wiped, 1);
    assert_eq!(report.cleanup.orphans_removed_at_launch, 2);
    assert_eq!(report.not_cleaned_up, 1);
    assert_eq!(report.damaged_records, 0);

    assert_eq!(report.worth_a_look.len(), 1);
    assert_eq!(report.worth_a_look[0].run, hostile);
    assert!(
        report.worth_a_look[0]
            .boundaries
            .contains(&Boundary::Limits)
    );
}

#[test]
fn no_page_repeats_text_from_the_sandbox() {
    let root = tempfile::tempdir().unwrap();
    let run = record(root.path(), hostile_run());
    let logs = load(root.path(), Some(&run)).unwrap();
    let health = Health {
        running: 1,
        abandoned: 0,
        removed: 4,
        stuck: 0,
    };
    let report = summarize(&logs, Some(health));
    let json = serde_json::to_string(&report).unwrap();
    let metrics = prometheus(&report);
    for page in [&timeline(&logs), &text(&report), &metrics, &json] {
        assert!(!page.contains("evil"), "{page}");
        assert!(!page.contains('\u{1b}'), "{page}");
    }
    for line in [
        "forkbox_policy_denials{boundary=\"egress\",kind=\"tunnel\"} 2",
        "forkbox_limit_hits{witness=\"host\",limit=\"blocked_calls\"} 7",
        "forkbox_sandboxes{state=\"removed_by_guard\"} 4",
    ] {
        assert!(metrics.lines().any(|found| found == line), "{metrics}");
    }
}

#[test]
fn missing_and_damaged_lines_are_reported() {
    let root = tempfile::tempdir().unwrap();
    let run = record(root.path(), hostile_run());
    let path = root.path().join(&run).join("host.jsonl");
    let whole = std::fs::read_to_string(&path).unwrap();
    let damaged = |content: String| {
        std::fs::write(&path, content).unwrap();
        summarize(&load(root.path(), None).unwrap(), None).damaged_records
    };
    let without_second: Vec<&str> = whole
        .lines()
        .enumerate()
        .filter_map(|(index, line)| (index != 1).then_some(line))
        .collect();
    assert_eq!(damaged(without_second.join("\n")), 1);
    assert_eq!(damaged(format!("{whole}{{\"sequence\"")), 1);
    assert_eq!(damaged(String::new()), 1);
    assert_eq!(damaged(whole), 0);

    let unknown = load(root.path(), Some("run_missing"));
    assert!(matches!(unknown, Err(ReportError::UnknownRun(_))));
}

#[test]
fn records_from_an_older_version_still_count() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join("run_old");
    std::fs::create_dir(&folder).unwrap();
    let row = |sequence: u32, event: &str| {
        format!("{{\"sequence\":{sequence},\"at_ms\":5,\"tenant\":\"t\",\"turn\":0,{event}}}\n")
    };
    let rows = [
        row(
            1,
            "\"event\":\"run_started\",\"trust\":\"hostile\",\"tier\":\"micro_vm\",\
             \"required_tier\":\"micro_vm\",\"reason\":\"x\"",
        ),
        row(
            2,
            "\"event\":\"egress_denied\",\"method\":\"GET\",\"target\":\"x\",\"reason\":\"x\"",
        ),
    ];
    std::fs::write(folder.join("host.jsonl"), rows.concat()).unwrap();
    let report = summarize(&load(root.path(), None).unwrap(), None);
    assert_eq!(report.damaged_records, 0);
    assert_eq!(report.denials.egress[&EgressDenial::Other], 1);
}
