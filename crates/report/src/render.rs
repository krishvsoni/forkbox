use std::collections::BTreeMap;
use std::fmt::{Display, Write};

use serde::Serialize;

use crate::label;
use crate::summary::{LimitCounts, Report};

pub fn text(report: &Report) -> String {
    let mut page = Page(String::new());
    let denials = &report.denials;
    let cleanup = &report.cleanup;
    page.row("runs", report.runs);
    page.0.push_str(
        "A denial means a rule held. It does not prove an attack: ordinary tools trip rules too.\n",
    );

    page.title("1  Guest and commands");
    page.row("commands outside the rules", denials.commands);
    page.row("bad control messages", kinds(&denials.rpc));
    page.row("limits, seen by the host", limits(&report.host_limits));
    if report.host_limits.runs_without_call_counts > 0 {
        page.row(
            "sandboxes with no call count",
            report.host_limits.runs_without_call_counts,
        );
    }
    page.row("limits, told by the guest", limits(&report.guest_limits));
    page.0
        .push_str("   What the guest tells is weaker: a captured guest can lie.\n");

    page.title("2  Network and tokens");
    page.row("requests denied", kinds(&denials.egress));
    page.row("tokens denied", kinds(&denials.capability));
    page.row("requests that only failed", report.failed_requests);

    page.title("3  Results");
    page.row("results rejected", kinds(&denials.artifact));
    page.row("secrets scrubbed from output", report.scrubbed_patterns);
    page.row("results that could not be read", report.failed_exports);

    page.title("4  Cleanup");
    page.row("tokens revoked before tests", cleanup.revoked_before_tests);
    page.row("tokens revoked at the stop", cleanup.revoked_at_stop);
    page.row("keys revoked", cleanup.keys_revoked);
    page.row("keys left to expire", cleanup.keys_left_to_expire);
    page.row("disks wiped", cleanup.disks_wiped);
    page.row("sandboxes destroyed", cleanup.sandboxes_destroyed);
    page.row("cleanups that failed", cleanup.failed);
    page.row("no confirmed cleanup in the log", report.not_cleaned_up);
    match &report.machine {
        Some(machine) => {
            page.row("running on this machine now", machine.running);
            page.row("abandoned on this machine now", machine.abandoned);
            page.row("caught by the guard so far", machine.removed);
            page.row("cleanup attempts that got stuck", machine.stuck);
        }
        None => page.row("this machine", "could not be asked"),
    }
    page.row("damaged or incomplete logs", report.damaged_records);

    if !report.stages.is_empty() {
        page.title("Stages, median and slowest in ms");
        for timing in &report.stages {
            let times = format!("{:>8} {:>8}", timing.median_ms, timing.slowest_ms);
            page.row(&label(timing.stage), times);
        }
    }
    if !report.worth_a_look.is_empty() {
        page.title("Worth a look: several host checks denied something in one run");
        for suspicion in &report.worth_a_look {
            let crossed: Vec<String> = suspicion.boundaries.iter().map(label).collect();
            page.row(&suspicion.run, crossed.join(", "));
        }
    }
    page.0
}

struct Page(String);

impl Page {
    fn title(&mut self, name: &str) {
        let _ = writeln!(self.0, "\n{name}");
    }

    fn row(&mut self, name: &str, value: impl Display) {
        let _ = writeln!(self.0, "   {name:<33} {value}");
    }
}

fn kinds<K: Serialize>(counts: &BTreeMap<K, u64>) -> String {
    if counts.is_empty() {
        return "0".to_owned();
    }
    let total: u64 = counts.values().sum();
    let each: Vec<String> = counts
        .iter()
        .map(|(kind, count)| format!("{} {count}", label(kind)))
        .collect();
    format!("{total}  ({})", each.join(", "))
}

fn limits(counts: &LimitCounts) -> String {
    named(counts)
        .map(|(name, count)| format!("{name} {count}"))
        .join(", ")
}

fn named(counts: &LimitCounts) -> [(&'static str, u64); 4] {
    [
        ("blocked_calls", counts.blocked_calls),
        ("process_limit", counts.process_limit),
        ("memory_kills", counts.memory_kills),
        ("open_file_limit", counts.open_file_limit),
    ]
}

pub fn prometheus(report: &Report) -> String {
    let mut page = String::new();
    let mut gauge = |name: &str, help: &str, rows: Vec<(String, u64)>| {
        let _ = writeln!(page, "# HELP forkbox_{name} {help}");
        let _ = writeln!(page, "# TYPE forkbox_{name} gauge");
        for (labels, value) in rows {
            let _ = writeln!(page, "forkbox_{name}{labels} {value}");
        }
    };
    let single = |value: u64| vec![(String::new(), value)];
    let denials = &report.denials;
    let cleanup = &report.cleanup;

    gauge("runs", "Runs with records.", single(report.runs as u64));
    let mut rows = vec![(
        pair("boundary", "command", "kind", "rule"),
        denials.commands,
    )];
    rows.extend(by_kind("rpc", &denials.rpc));
    rows.extend(by_kind("egress", &denials.egress));
    rows.extend(by_kind("capability", &denials.capability));
    rows.extend(by_kind("artifact", &denials.artifact));
    gauge(
        "policy_denials",
        "Denials by host boundary. A denial is not a confirmed attack.",
        rows,
    );
    let rows = [("host", report.host_limits), ("guest", report.guest_limits)]
        .iter()
        .flat_map(|(witness, counts)| {
            named(counts).map(|(name, count)| (pair("witness", witness, "limit", name), count))
        })
        .collect();
    gauge(
        "limit_hits",
        "Limits hit. Counts from the guest are weaker.",
        rows,
    );
    gauge(
        "sandboxes_without_call_counts",
        "Sandboxes whose blocked calls the host could not count.",
        single(report.host_limits.runs_without_call_counts),
    );
    gauge(
        "scrubbed_patterns",
        "Secrets scrubbed from output.",
        single(report.scrubbed_patterns),
    );
    let steps = [
        ("revoked_before_tests", cleanup.revoked_before_tests),
        ("revoked_at_stop", cleanup.revoked_at_stop),
        ("keys_revoked", cleanup.keys_revoked),
        ("keys_left_to_expire", cleanup.keys_left_to_expire),
        ("disks_wiped", cleanup.disks_wiped),
        ("sandboxes_destroyed", cleanup.sandboxes_destroyed),
        ("failed", cleanup.failed),
        ("unconfirmed", report.not_cleaned_up),
    ];
    gauge(
        "cleanup",
        "Cleanup steps in the records.",
        one_label("step", &steps),
    );
    if let Some(machine) = &report.machine {
        let states = [
            ("running", machine.running),
            ("abandoned", machine.abandoned),
            ("removed_by_guard", machine.removed),
            ("stuck", machine.stuck),
        ];
        gauge(
            "sandboxes",
            "Sandboxes on this machine.",
            one_label("state", &states),
        );
    }
    gauge(
        "damaged_records",
        "Host logs with missing or unreadable lines.",
        single(report.damaged_records),
    );
    let rows = report.stages.iter().map(|timing| {
        let labels = format!("{{stage=\"{}\"}}", label(timing.stage));
        (labels, timing.median_ms)
    });
    gauge(
        "stage_median_milliseconds",
        "Median time per stage.",
        rows.collect(),
    );
    page
}

fn by_kind<K: Serialize>(boundary: &str, counts: &BTreeMap<K, u64>) -> Vec<(String, u64)> {
    counts
        .iter()
        .map(|(kind, count)| (pair("boundary", boundary, "kind", &label(kind)), *count))
        .collect()
}

fn one_label(name: &str, rows: &[(&str, u64)]) -> Vec<(String, u64)> {
    rows.iter()
        .map(|(value, count)| (format!("{{{name}=\"{value}\"}}"), *count))
        .collect()
}

fn pair(first: &str, one: &str, second: &str, two: &str) -> String {
    format!("{{{first}=\"{one}\",{second}=\"{two}\"}}")
}
