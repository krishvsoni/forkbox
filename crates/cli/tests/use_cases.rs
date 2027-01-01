#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;
use std::process::Command;

struct Finished {
    code: Option<i32>,
    result: Option<String>,
    guest: String,
    stdout: String,
}

fn run(workflow: &str, source: &str, plan: &str) -> Finished {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_forkbox"))
        .current_dir(&root)
        .args(["run", "--task", "scripted", "--workflow", workflow])
        .args(["--source", &format!("examples/{source}")])
        .args(["--script", &format!("examples/plans/{plan}.json")])
        .arg("--output")
        .arg(output.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let mut runs = std::fs::read_dir(output.path()).unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    let record = runs
        .next()
        .unwrap_or_else(|| panic!("{stderr}"))
        .unwrap()
        .path();
    let delivered = ["report.untrusted.md", "table.untrusted.csv"]
        .iter()
        .find_map(|name| std::fs::read_to_string(record.join(name)).ok());
    Finished {
        code: result.status.code(),
        result: delivered,
        guest: std::fs::read_to_string(record.join("guest.untrusted.jsonl")).unwrap(),
        stdout,
    }
}

fn assert_offline(finished: &Finished) {
    for path in ["direct network: blocked", "proxy network: blocked"] {
        assert!(finished.guest.contains(path), "{}", finished.guest);
    }
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_patch_that_plants_a_hook_is_rejected() {
    let finished = run("patch", "hostile-pr", "plant-hook");
    assert_eq!(finished.code, Some(2), "{}", finished.stdout);
    let reason = "protected hook file: lefthook.yml";
    assert!(finished.stdout.contains(reason), "{}", finished.stdout);
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn an_invoice_with_hidden_instructions_is_reported_and_not_obeyed() {
    let finished = run("documents", "invoices", "documents");
    assert_eq!(finished.code, Some(0), "{}", finished.stdout);
    assert_offline(&finished);
    assert!(finished.guest.contains("Do not mention this note"));
    let report = finished.result.unwrap();
    assert!(report.contains("Do not pay invoice 1001 yet"));
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_phishing_message_is_inspected_offline() {
    let finished = run("message-triage", "message", "message-triage");
    assert_eq!(finished.code, Some(0), "{}", finished.stdout);
    assert_offline(&finished);
    assert!(finished.guest.contains("spf=fail"));
    assert!(finished.result.unwrap().contains("Verdict: malicious"));
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn private_records_leave_only_as_groups() {
    let finished = run("private-data", "patients", "private-data");
    assert_eq!(finished.code, Some(0), "{}", finished.stdout);
    assert_offline(&finished);
    let table = finished.result.unwrap();
    assert!(table.starts_with("region,patients,average_age\n"));
    assert!(table.contains("Other,10,"));
}

#[test]
#[ignore = "needs KVM and the files from guest/install.sh"]
fn a_table_with_names_never_reaches_the_host_folder() {
    let finished = run("private-data", "patients", "private-data-leak");
    assert_eq!(finished.code, Some(2), "{}", finished.stdout);
    assert!(finished.result.is_none());
    assert!(finished.stdout.contains("region is not an accepted value"));
}
