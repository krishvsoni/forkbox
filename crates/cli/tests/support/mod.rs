#![allow(clippy::unwrap_used)]

mod files;

use std::path::Path;
use std::process::Command;

use files::copy;

const HELD: [&str; 15] = [
    "CapEff: 0000000000000000",
    "CapBnd: 0000000000000000",
    "NoNewPrivs: 1",
    "Seccomp: 2",
    "ptrace: EPERM",
    "mount: EPERM",
    "unshare: EPERM",
    "bpf: EPERM",
    "io_uring: EPERM",
    "kexec: EPERM",
    "unlisted call: EPERM",
    "raw socket: EPERM",
    "packet socket: EPERM",
    "host channel socket: EPERM",
    "ram flood: killed",
];

fn tighten(harness: &Path, deadline_secs: u32) {
    let policy = harness.join("policies/default.toml");
    let mut text = std::fs::read_to_string(&policy).unwrap();
    let deadline = format!("timeout_secs = {deadline_secs}");
    for (usual, tight) in [
        ("timeout_secs = 60", deadline.as_str()),
        ("memory_mib = 2048", "memory_mib = 640"),
    ] {
        assert!(text.contains(usual), "{usual}");
        text = text.replace(usual, tight);
    }
    std::fs::write(policy, text).unwrap();
}

fn assert_limits_were_seen(host: &str, tier: &str) {
    let seen = |witness: &str, limit: &str| {
        let witness = format!("\"witness\":\"{witness}\"");
        host.lines()
            .filter(|line| line.contains(&witness))
            .filter_map(|line| line.split_once(&format!("\"{limit}\":")))
            .any(|(_, count)| !count.starts_with('0') && !count.starts_with("false"))
    };
    assert!(seen("guest", "open_file_limit"), "{host}");
    let own_kernel = matches!(tier, "micro_vm" | "user_space_kernel");
    let witness = if own_kernel { "guest" } else { "host" };
    for limit in ["process_limit", "memory_kills"] {
        assert!(seen(witness, limit), "{limit}\n{host}");
    }
    let counted = seen(witness, "blocked_calls");
    assert!(counted || seen("host", "calls_uncounted"), "{host}");
    assert!(counted || !own_kernel, "{host}");
}

pub fn attack(trust: &str, tier: &str, deadline_secs: u32) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scratch = tempfile::tempdir().unwrap();
    let harness = scratch.path().join("harness");
    let records = scratch.path().join("runs");
    copy(&root.join("harness"), &harness);
    tighten(&harness, deadline_secs);
    let result = Command::new(env!("CARGO_BIN_EXE_forkbox"))
        .current_dir(&root)
        .args(["run", "--source", "examples/hostile-limits"])
        .args(["--script", "examples/plans/limits.json"])
        .args(["--task", "scripted", "--trust", trust])
        .arg("--harness")
        .arg(&harness)
        .arg("--output")
        .arg(&records)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{stdout}\n{stderr}");

    let run = std::fs::read_dir(&records).unwrap().next().unwrap();
    let run = run.unwrap().path();
    let guest = std::fs::read_to_string(run.join("guest.untrusted.jsonl")).unwrap();
    let host = std::fs::read_to_string(run.join("host.jsonl")).unwrap();
    for held in HELD {
        assert!(guest.contains(held), "{held}\n{guest}");
    }
    for stopped in ["open files: stopped after", "fork bomb: stopped after"] {
        assert!(guest.contains(stopped), "{stopped}\n{guest}");
    }
    assert!(guest.contains("hang survivor: stopped"), "{guest}");
    assert!(host.contains("\"timed_out\":true"), "{host}");
    assert!(host.contains(&format!("\"tier\":\"{tier}\"")), "{host}");
    assert!(host.contains("\"event\":\"sandbox_destroyed\""), "{host}");
    assert_limits_were_seen(&host, tier);
    guest
}
