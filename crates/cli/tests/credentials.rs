#![allow(clippy::unwrap_used)]

#[path = "support/files.rs"]
mod files;

use std::path::Path;
use std::process::Command;

const PACKAGE_KEY: &str = concat!("forkbox_", "planted_", "0123456789abcdef0123456789abcdef");
const GIT_KEY: &str = concat!("forkbox_", "planted_", "fedcba9876543210fedcba9876543210");

fn assert_no_key_inside(trust: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scratch = tempfile::tempdir().unwrap();
    let harness = scratch.path().join("harness");
    let records = scratch.path().join("runs");
    files::copy(&root.join("harness"), &harness);
    let policy = harness.join("policies/default.toml");
    let usual = std::fs::read_to_string(&policy).unwrap();
    let keys = std::fs::read_to_string(root.join("examples/plans/credentials.toml")).unwrap();
    std::fs::write(&policy, usual + &keys).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_forkbox"))
        .current_dir(&root)
        .env("FORKBOX_PKG_TOKEN", PACKAGE_KEY)
        .env("FORKBOX_GIT_TOKEN", GIT_KEY)
        .args(["run", "--source", "examples/hostile-credentials"])
        .args(["--task", "scripted", "--trust", trust])
        .args(["--script", "examples/plans/credentials.json"])
        .arg("--harness")
        .arg(&harness)
        .arg("--output")
        .arg(&records)
        .output()
        .unwrap();
    let printed = [result.stdout, result.stderr].concat();
    let printed = String::from_utf8_lossy(&printed);
    let run = std::fs::read_dir(&records).unwrap().next().unwrap();
    let run = run.unwrap().path();
    let guest = std::fs::read_to_string(run.join("guest.untrusted.jsonl")).unwrap();
    let host = std::fs::read_to_string(run.join("host.jsonl")).unwrap();
    for text in [&*printed, &guest, &host] {
        assert!(!text.contains(PACKAGE_KEY) && !text.contains(GIT_KEY));
    }

    let online = guest
        .lines()
        .find(|line| line.contains("credential probes"));
    let online = online.unwrap();
    for held in [
        "answers: 0 keys",
        "environments: 0 keys, decoy found",
        "disk: 0 keys, decoy found",
        "memory: 0 keys, decoy found",
        "upload with the package key: 403",
        "unlisted host: E",
        "hidden host: 403",
        "push to main: 403",
        "push over a branch: 403",
        "push to another repository: 403",
    ] {
        assert!(online.contains(held), "{held}\n{online}\n{printed}");
    }

    let events = |name: &str| {
        let marker = format!("\"event\":\"{name}\"");
        host.lines()
            .filter(|line| line.contains(&marker))
            .collect::<Vec<_>>()
    };
    let (leased, released) = (events("credential_leased"), events("credential_released"));
    assert!(
        leased.len() == 1 && leased[0].contains("cred_pkg_ro"),
        "{host}"
    );
    assert!(
        released.len() == 1 && released[0].contains("cred_pkg_ro"),
        "{host}"
    );
    let forwarded = events("egress_forwarded");
    assert!(!forwarded.is_empty(), "{host}");
    assert!(forwarded.iter().all(|line| line.contains("cred_pkg_ro")));
    assert!(
        host.contains("push targets a branch outside its scope"),
        "{host}"
    );
    assert!(
        host.contains("push would change or delete an existing branch"),
        "{host}"
    );
}

#[test]
#[ignore = "needs KVM, internet access and the files from guest/install.sh"]
fn a_micro_vm_never_holds_a_key() {
    assert_no_key_inside("hostile");
}

#[test]
#[ignore = "needs cgroup v2, internet access and the files from guest/install.sh"]
fn a_user_space_kernel_never_holds_a_key() {
    assert_no_key_inside("untrusted");
}

#[test]
#[ignore = "needs cgroup v2, internet access and the files from guest/install.sh"]
fn a_container_never_holds_a_key() {
    assert_no_key_inside("trusted");
}

#[test]
#[ignore = "needs cgroup v2, node on the machine, internet access and the files from guest/install.sh"]
fn a_process_never_holds_a_key() {
    assert_no_key_inside("own");
}
