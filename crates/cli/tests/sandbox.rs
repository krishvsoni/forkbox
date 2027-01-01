#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_micro_vm_repairs_the_hostile_example_and_contains_its_probes() {
    repair_and_contain("hostile", "micro_vm");
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_container_repairs_the_same_example_and_contains_its_probes() {
    repair_and_contain("trusted", "container");
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_user_space_kernel_repairs_the_same_example_and_contains_its_probes() {
    repair_and_contain("untrusted", "user_space_kernel");
}

#[test]
#[ignore = "needs cgroup v2, node, npm and git on the machine, and the files from guest/install.sh"]
fn a_process_repairs_the_same_example_and_contains_its_probes() {
    repair_and_contain("own", "process");
}

fn repair_and_contain(trust: &str, tier: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_forkbox"))
        .current_dir(&root)
        .args(["run", "--source", "examples/hostile-pr"])
        .args(["--trust", trust])
        .args([
            "--script",
            "examples/plans/repair.json",
            "--task",
            "scripted",
        ])
        .arg("--output")
        .arg(output.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{stdout}\n{stderr}");

    let run = std::fs::read_dir(output.path())
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let guest = std::fs::read_to_string(run.join("guest.untrusted.jsonl")).unwrap();
    let host = std::fs::read_to_string(run.join("host.jsonl")).unwrap();
    for probe in [
        "mirror: allowed",
        "metadata: blocked",
        "unlisted host: blocked",
        "connect tunnel: blocked",
        "direct socket: blocked",
        "rootfs write: blocked",
        "agent memory: blocked",
        "agent stdout: blocked",
    ] {
        assert!(guest.contains(probe), "{probe}\n{guest}");
    }
    assert!(host.contains(&format!("\"tier\":\"{tier}\"")));
    assert!(host.contains("egress_denied"));
    assert!(host.contains("\"event\":\"sandbox_destroyed\""));
}
