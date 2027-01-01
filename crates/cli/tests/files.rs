#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

struct Finished {
    guest: String,
    host: String,
    stdout: String,
    report: Option<String>,
}

fn run(trust: &str, probe: &str) -> Finished {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scratch = tempfile::tempdir().unwrap();
    let plan = scratch.path().join("plan.json");
    let script = format!(
        r#"[[{{"action":"run_command","program":"python3","args":["probe.py","{probe}"]}}],
            [{{"action":"finish","summary":"done"}}]]"#
    );
    std::fs::write(&plan, script).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_forkbox"))
        .current_dir(&root)
        .args(["run", "--source", "examples/hostile-files"])
        .args(["--workflow", "documents", "--task", "scripted"])
        .args(["--trust", trust, "--script"])
        .arg(&plan)
        .arg("--output")
        .arg(scratch.path().join("runs"))
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    let mut runs = std::fs::read_dir(scratch.path().join("runs")).unwrap();
    let record = runs.next().unwrap().unwrap().path();
    let read = |name: &str| std::fs::read_to_string(record.join(name)).ok();
    Finished {
        guest: read("guest.untrusted.jsonl").unwrap(),
        host: read("host.jsonl").unwrap(),
        stdout: format!("{}{stderr}", String::from_utf8_lossy(&result.stdout)),
        report: read("report.untrusted.md"),
    }
}

fn assert_closed(trust: &str) {
    let finished = run(trust, "look");
    for expected in [
        "devices: fd,full,null,random,stderr,stdin,stdout,urandom,zero",
        "sys entries: 0",
        "kernel view: hidden",
        "raw disks: 0",
        "host paths: 0",
        "make a pipe: EPERM",
        "system write: EROFS",
        "run from tmp: EACCES",
        "workspace bytes: ENOSPC",
        "tmp bytes: ENOSPC",
        "workspace files: ENOSPC near the limit",
        "finished",
    ] {
        assert!(
            finished.guest.contains(expected),
            "{expected}\n{}\n{}",
            finished.guest,
            finished.stdout
        );
    }
    for (probe, reason) in [
        ("symlink", "path goes through a symlink"),
        ("parent", "path goes through a symlink"),
        ("folder", "not a regular file"),
        ("oversized", "file is over the size limit"),
    ] {
        let finished = run(trust, probe);
        assert!(
            finished.stdout.contains(reason),
            "{probe}: {}",
            finished.stdout
        );
        assert!(finished.report.is_none() && finished.host.contains("artifact_rejected"));
        assert!(finished.host.contains("\"event\":\"sandbox_destroyed\""));
    }
    let private = run(trust, "private");
    let report = private.report.unwrap_or(private.stdout);
    assert_eq!(report, "only the owner may read this\n");
    let swapped = run(trust, "swap").report.unwrap_or_default();
    assert!(!swapped.contains("root:"), "{swapped}");
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_micro_vm_leaks_no_file() {
    assert_closed("hostile");
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_user_space_kernel_leaks_no_file() {
    assert_closed("untrusted");
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_container_leaks_no_file() {
    assert_closed("trusted");
}

#[test]
#[ignore = "needs cgroup v2, python3 on the machine, and the files from guest/install.sh"]
fn a_process_leaks_no_file() {
    assert_closed("own");
}
