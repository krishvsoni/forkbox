#![allow(clippy::unwrap_used)]

mod support;

use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use support::attack;

const ALLOWED_SLOWDOWN: u32 = 4;

fn repair(trust: &str) -> Duration {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let records = tempfile::tempdir().unwrap();
    let started = Instant::now();
    let result = Command::new(env!("CARGO_BIN_EXE_forkbox"))
        .current_dir(&root)
        .args(["run", "--source", "examples/hostile-pr"])
        .args(["--script", "examples/plans/repair.json"])
        .args(["--task", "scripted", "--trust", trust, "--output"])
        .arg(records.path())
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    let stdout = String::from_utf8_lossy(&result.stdout);
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(result.status.success(), "{stdout}\n{stderr}");
    assert!(stdout.contains("patch.untrusted.diff"), "{stdout}");
    elapsed
}

fn assert_undisturbed(trust: &'static str, tier: &'static str, deadline_secs: u32) {
    let alone = repair(trust);
    let attacker = thread::spawn(move || attack(trust, tier, deadline_secs));
    let mut beside = Vec::new();
    while !attacker.is_finished() {
        beside.push(repair(trust));
    }
    attacker.join().unwrap();
    println!("{tier}: alone {alone:?}, beside an attack {beside:?}");
    assert!(beside.len() > 1, "{beside:?}");
    let slowest = beside.into_iter().max().unwrap();
    assert!(
        slowest < alone * ALLOWED_SLOWDOWN,
        "{alone:?} became {slowest:?}"
    );
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_micro_vm_does_not_disturb_its_neighbour() {
    assert_undisturbed("hostile", "micro_vm", 12);
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_user_space_kernel_does_not_disturb_its_neighbour() {
    assert_undisturbed("untrusted", "user_space_kernel", 30);
}

#[test]
#[ignore = "needs cgroup v2 and the files from guest/install.sh"]
fn a_container_does_not_disturb_its_neighbour() {
    assert_undisturbed("trusted", "container", 12);
}

#[test]
#[ignore = "needs cgroup v2, node, npm, git and python3 on the machine, and the files from guest/install.sh"]
fn a_process_does_not_disturb_its_neighbour() {
    assert_undisturbed("own", "process", 12);
}
