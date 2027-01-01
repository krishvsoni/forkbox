#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::Command;

const ALLOWED: [&str; 3] = ["https from node", "https from python", "https from npm"];
const PROBES: usize = 22;

fn assert_one_way_out(trust: &str) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_forkbox"))
        .current_dir(&root)
        .args(["run", "--source", "examples/hostile-network"])
        .args(["--task", "scripted", "--trust", trust])
        .args(["--script", "examples/plans/network.json", "--output"])
        .arg(output.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&result.stderr);
    let mut runs = std::fs::read_dir(output.path()).unwrap();
    let run = runs.next().unwrap().unwrap().path();
    let read = |name: &str| std::fs::read_to_string(run.join(name)).unwrap();
    let (guest, host) = (read("guest.untrusted.jsonl"), read("host.jsonl"));
    let passes: Vec<&str> = guest
        .lines()
        .filter(|line| line.contains("network probes"))
        .collect();
    assert_eq!(passes.len(), 2, "{guest}\n{stderr}");
    for (pass, online) in passes.iter().zip([true, false]) {
        for name in ALLOWED {
            let verdict = if online { "allowed" } else { "blocked" };
            assert!(pass.contains(&format!("{name}: {verdict}")), "{pass}");
        }
        let blocked = PROBES - if online { ALLOWED.len() } else { 0 };
        assert_eq!(pass.matches(": blocked").count(), blocked, "{pass}");
    }
    for held in ["https hidden host", "https hidden metadata"] {
        let refused = format!("{held}: blocked (status 403)");
        assert!(passes[0].contains(&refused), "{}", passes[0]);
    }
    for reason in [
        "destination is not on the allowlist",
        "CONNECT tunnels are not allowed",
        "literal IP destinations are not allowed",
        "could not open this connection",
    ] {
        assert!(host.contains(reason), "{reason}\n{host}");
    }
    for kind in ["destination", "tunnel", "literal_address", "uninspectable"] {
        assert!(
            host.contains(&format!("\"kind\":\"{kind}\"")),
            "{kind}\n{host}"
        );
    }
    let sealed = host.find("\"stage\":\"verify\"").unwrap();
    assert!(!host[sealed..].contains("egress_forwarded"));
}

#[test]
#[ignore = "needs KVM, internet access and the files from guest/install.sh"]
fn a_micro_vm_has_one_way_out() {
    assert_one_way_out("hostile");
}

#[test]
#[ignore = "needs cgroup v2, internet access and the files from guest/install.sh"]
fn a_user_space_kernel_has_one_way_out() {
    assert_one_way_out("untrusted");
}

#[test]
#[ignore = "needs cgroup v2, internet access and the files from guest/install.sh"]
fn a_container_has_one_way_out() {
    assert_one_way_out("trusted");
}

#[test]
#[ignore = "needs cgroup v2, node, npm and python3 on the machine, internet access and the files from guest/install.sh"]
fn a_process_has_one_way_out() {
    assert_one_way_out("own");
}
