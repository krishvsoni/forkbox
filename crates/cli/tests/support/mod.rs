#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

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

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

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
    assert!(host.contains("\"stage\":\"confirmed\""), "{host}");
    guest
}
